//go:build ignore

// Generates certwatch test fixtures with real certificates at controlled
// expiry offsets, plus Routes/Ingresses/Certificates referencing them.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"time"
)

// base is the fixed moment all fixtures are relative to. The tests pin
// State.Now to the same value, so the fixtures never go stale.
var base = time.Date(2026, 8, 6, 12, 0, 0, 0, time.UTC)

var (
	serial int64
	caKey  *ecdsa.PrivateKey
	caCert *x509.Certificate
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func initCA() {
	caKey = must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Internal CA"},
		NotBefore: base.Add(-24 * time.Hour), NotAfter: base.Add(3650 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der := must(x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, caKey))
	caCert = must(x509.ParseCertificate(der))
}

// mkCert issues a certificate from the fixture CA, or a self-signed one.
func mkCert(cn string, sans []string, notAfter time.Time, selfIssuer bool) string {
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	serial++
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial + 1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    base.Add(-30 * 24 * time.Hour),
		NotAfter:     notAfter,
		DNSNames:     sans,
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	parent, signer := caCert, caKey
	if selfIssuer {
		parent, signer = tmpl, key
	}
	der := must(x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer))
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func secret(ns, name, crt string) map[string]any {
	return map[string]any{
		"metadata": map[string]any{"namespace": ns, "name": name},
		"type":     "kubernetes.io/tls",
		"data":     map[string]any{"tls.crt": b64(crt), "tls.key": b64("KEY")},
	}
}

func write(path string, items []any) {
	b, _ := json.MarshalIndent(map[string]any{"items": items}, "", " ")
	if err := os.WriteFile(path, append(b, '\n'), 0644); err != nil {
		panic(err)
	}
}

func main() {
	dir := "testdata/basic"
	os.MkdirAll(dir, 0755)
	initCA()
	now := base

	// Certs at various expiries.
	good := mkCert("*.example.com", []string{"*.example.com"}, now.Add(200*24*time.Hour), false)
	soon := mkCert("api.example.com", []string{"api.example.com"}, now.Add(5*24*time.Hour), false)
	expired := mkCert("old.example.com", []string{"old.example.com"}, now.Add(-3*24*time.Hour), false)
	wrongSAN := mkCert("other.example.com", []string{"other.example.com"}, now.Add(100*24*time.Hour), false)

	write(dir+"/secrets.json", []any{
		secret("payments", "wildcard-tls", good),
		secret("payments", "api-tls", soon),
		secret("legacy", "old-tls", expired),
		secret("apps", "mismatch-tls", wrongSAN),
		secret("orphans", "unused-tls", mkCert("unused.example.com", []string{"unused.example.com"}, now.Add(90*24*time.Hour), false)),
	})

	route := func(ns, name, host, term, cert string) map[string]any {
		tls := map[string]any{"termination": term, "insecureEdgeTerminationPolicy": "Redirect"}
		if cert != "" {
			tls["certificate"] = cert
			tls["key"] = "KEY"
		}
		return map[string]any{
			"metadata": map[string]any{"namespace": ns, "name": name},
			"spec":     map[string]any{"host": host, "to": map[string]any{"name": name + "-svc"}, "tls": tls},
		}
	}
	write(dir+"/routes.json", []any{
		route("payments", "api", "api.example.com", "edge", ""),              // soon-expiring via cert-manager
		route("apps", "portal", "portal.example.com", "edge", ""),            // host not covered
		route("legacy", "embedded", "embedded.example.com", "edge", expired), // embedded + expired
		route("payments", "wild", "shop.example.com", "edge", ""),            // covered by wildcard
	})

	cmCert := func(ns, name, secretName string, dns []string, ready bool) map[string]any {
		cond := map[string]any{"type": "Ready", "status": "True", "reason": "Ready", "message": "Certificate is up to date"}
		if !ready {
			cond = map[string]any{"type": "Ready", "status": "False", "reason": "DoesNotExist", "message": "Issuing certificate as Secret does not exist"}
		}
		return map[string]any{
			"metadata": map[string]any{"namespace": ns, "name": name},
			"spec":     map[string]any{"secretName": secretName, "dnsNames": dns, "issuerRef": map[string]any{"name": "internal-ca", "kind": "ClusterIssuer"}},
			"status":   map[string]any{"conditions": []any{cond}},
		}
	}
	write(dir+"/certificates.json", []any{
		cmCert("payments", "api-cert", "api-tls", []string{"api.example.com"}, true),
		cmCert("apps", "portal-cert", "mismatch-tls", []string{"portal.example.com"}, true), // secret covers other.* not portal.*
		cmCert("apps", "broken-cert", "does-not-exist", []string{"broken.example.com"}, false),
	})

	ing := func(ns, name, host, secretName string) map[string]any {
		return map[string]any{
			"metadata": map[string]any{"namespace": ns, "name": name},
			"spec": map[string]any{
				"tls":   []any{map[string]any{"hosts": []any{host}, "secretName": secretName}},
				"rules": []any{map[string]any{"host": host}},
			},
		}
	}
	write(dir+"/ingresses.json", []any{
		ing("apps", "web", "web.example.com", "mismatch-tls"), // secret covers other.* not web.*
	})

	fmt.Println("fixtures written to", dir)
}
