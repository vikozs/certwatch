package rules

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/vikozs/certwatch/internal/model"
)

var serial int64

func pemCert(t *testing.T, from, to time.Duration, sans ...string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial++
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "x.example.com"},
		NotBefore: fixtureTime.Add(from), NotAfter: fixtureTime.Add(to), DNSNames: sans}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

const day = 24 * time.Hour

func parse(t *testing.T, p string) model.ParsedCert {
	t.Helper()
	c, err := model.ParseCertPEM([]byte(p), "test")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func good(t *testing.T, sans ...string) model.ParsedCert {
	return parse(t, pemCert(t, -day, 200*day, sans...))
}

func obj[T any](t *testing.T, js string) T {
	t.Helper()
	var v T
	if err := json.Unmarshal([]byte(js), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func state() model.State {
	return model.State{Now: fixtureTime, ParsedSecrets: map[string]model.ParsedCert{}, EdgeCerts: map[string]model.ParsedCert{}, InvalidSecrets: map[string]string{}}
}

func check(st model.State, rule string) []model.Finding {
	cfg := DefaultConfig()
	cfg.EdgeProbed = true
	return Run(st, cfg, map[string]bool{rule: true})
}

func TestIngressEdgeMismatch(t *testing.T) {
	st := state()
	st.Ingresses = []model.Ingress{
		obj[model.Ingress](t, `{"metadata":{"namespace":"a","name":"i"},"spec":{"tls":[{"hosts":["a.example.com"],"secretName":"s"}]}}`),
		obj[model.Ingress](t, `{"metadata":{"namespace":"a","name":"nohosts"},"spec":{"tls":[{"secretName":"s"}],"rules":[{"host":"b.example.com"},{}]}}`),
	}
	c := good(t, "*.example.com")
	st.ParsedSecrets["a/s"] = c
	st.EdgeCerts["a.example.com"], st.EdgeCerts["b.example.com"] = c, c
	if fs := check(st, "edge-cluster-mismatch"); len(fs) != 0 {
		t.Fatalf("same cert flagged: %+v", fs)
	}
	// Reissued: same subject and dates, different key.
	other := good(t, "*.example.com")
	st.EdgeCerts["a.example.com"], st.EdgeCerts["b.example.com"] = other, other
	if fs := check(st, "edge-cluster-mismatch"); len(fs) != 2 {
		t.Fatalf("want both ingresses, got %+v", fs)
	}
}

func TestRouteCertSelection(t *testing.T) {
	cm := func(ns, secret, dns string) model.CMCertificate {
		return obj[model.CMCertificate](t, `{"metadata":{"namespace":"`+ns+`"},"spec":{"secretName":"`+secret+`","dnsNames":["`+dns+`"]}}`)
	}
	st := state()
	st.Certificates = []model.CMCertificate{cm("other", "exact", "app.example.com"), cm("apps", "wild", "*.Example.com"), cm("apps", "exact", "app.example.com")}
	for _, k := range []string{"other/exact", "apps/wild", "apps/exact", "apps/ext"} {
		st.ParsedSecrets[k] = good(t, "app.example.com")
	}
	route := obj[model.Route](t, `{"metadata":{"namespace":"apps"},"spec":{"host":"App.example.com","tls":{"termination":"edge"}}}`)
	want := func(r model.Route, w string) {
		t.Helper()
		if _, src, ok := clusterCertForRoute(st, r); !ok || !strings.HasPrefix(src, w) {
			t.Errorf("got %q %v, want %q", src, ok, w)
		}
	}
	want(route, "secret/apps/exact")
	st.Certificates = st.Certificates[:2]
	want(route, "secret/apps/wild")
	st.Certificates = st.Certificates[:1]
	want(route, "secret/other/exact (matched")
	want(obj[model.Route](t, `{"metadata":{"namespace":"apps"},"spec":{"host":"app.example.com","tls":{"externalCertificate":{"name":"ext"}}}}`), "secret/apps/ext")

	// An unreadable inline cert must not be replaced by some other cert.
	bad := obj[model.Route](t, `{"metadata":{"namespace":"apps"},"spec":{"host":"app.example.com","tls":{"certificate":"garbage"}}}`)
	if _, src, ok := clusterCertForRoute(st, bad); ok {
		t.Errorf("unreadable inline cert replaced by %s", src)
	}
	st.Routes = []model.Route{bad}
	if fs := check(st, "embedded-route-cert"); len(fs) != 1 || fs[0].Severity != model.SevCritical {
		t.Errorf("%+v", fs)
	}
}

func TestEmbeddedCertSeverityFollowsExpiry(t *testing.T) {
	for _, c := range []struct {
		left time.Duration
		sev  model.Severity
		text string
	}{{200 * day, model.SevWarning, "carries an inline"}, {20 * day, model.SevWarning, "expires in 20 days"},
		{3 * day, model.SevCritical, "expires in 3 days"}, {-time.Hour, model.SevCritical, "EXPIRED less than a day ago"}} {
		st := state()
		var r model.Route
		b, _ := json.Marshal(pemCert(t, -300*day, c.left, "a.example.com"))
		r = obj[model.Route](t, `{"spec":{"host":"a.example.com","tls":{"certificate":`+string(b)+`}}}`)
		st.Routes = []model.Route{r}
		fs := check(st, "embedded-route-cert")
		if len(fs) != 1 || fs[0].Severity != c.sev || !strings.Contains(fs[0].Title, c.text) {
			t.Errorf("%v left: %+v", c.left, fs)
		}
	}
}

func TestEdgeHostCoverage(t *testing.T) {
	st := state()
	st.EdgeCerts["a.example.com"] = good(t, "default.example.net")
	fs := check(st, "host-not-covered")
	if len(fs) != 1 || fs[0].Object != "edge/a.example.com" || fs[0].Severity != model.SevCritical {
		t.Fatalf("%+v", fs)
	}
	// The cluster promises no HTTPS for this host.
	st.Routes = []model.Route{obj[model.Route](t, `{"spec":{"host":"a.example.com"}}`)}
	if fs := check(st, "host-not-covered"); len(fs) != 1 || fs[0].Severity != model.SevInfo {
		t.Fatalf("%+v", fs)
	}
}

func TestCertificateDates(t *testing.T) {
	st := state()
	st.ParsedSecrets["a/future"] = parse(t, pemCert(t, 2*day, 90*day, "a.example.com"))
	st.ParsedSecrets["a/just"] = parse(t, pemCert(t, -90*day, -time.Hour, "a.example.com"))
	got := map[string]model.Finding{}
	for _, f := range check(st, "secret-cert-expiry") {
		got[f.Object] = f
	}
	if f := got["secret/a/future"]; f.Severity != model.SevCritical || !strings.Contains(f.Title, "not valid until 2026-08-08") {
		t.Errorf("%+v", f)
	}
	if f := got["secret/a/just"]; f.DaysLeft == nil || *f.DaysLeft != -1 {
		t.Errorf("%+v", f)
	}
}

func TestNoSANIsNotCovered(t *testing.T) {
	if good(t).CoversHost("x.example.com") {
		t.Error("a CN alone must not count as cover")
	}
}

func TestBrokenLeafIsNotReplacedByIntermediate(t *testing.T) {
	broken := "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
	s := model.Secret{Data: model.SecretData{TLSCrt: base64.StdEncoding.EncodeToString([]byte(broken + pemCert(t, -day, day)))}}
	if _, err := model.ParseTLSSecret(s); err == nil {
		t.Error("want an error")
	}
	st := state()
	st.InvalidSecrets["a/b"] = "x"
	if fs := check(st, "unreadable-tls-secret"); len(fs) != 1 {
		t.Errorf("%+v", fs)
	}
}
