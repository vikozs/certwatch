package model

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"strings"
	"time"
)

// MatchHost reports whether pattern (a cert SAN) matches host. Supports a single
// leftmost wildcard label, per RFC 6125: "*.example.com" matches "a.example.com"
// but not "example.com" nor "a.b.example.com".
func MatchHost(pattern, host string) bool {
	pattern = strings.ToLower(strings.TrimSuffix(pattern, "."))
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if pattern == host {
		return true
	}
	if !strings.HasPrefix(pattern, "*.") {
		return false
	}
	suffix := pattern[1:] // ".example.com"
	if !strings.HasSuffix(host, suffix) {
		return false
	}
	// The wildcard covers exactly one label: no extra dot in the prefix.
	prefix := host[:len(host)-len(suffix)]
	return prefix != "" && !strings.Contains(prefix, ".")
}

// ParseCertPEM parses the leaf certificate from a PEM bundle. The first
// certificate must be readable: silently moving on to the next one would report
// an intermediate CA in place of the broken leaf.
func ParseCertPEM(pemData []byte, source string) (ParsedCert, error) {
	var leaf *x509.Certificate
	rest := pemData
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			if leaf == nil {
				return ParsedCert{}, fmt.Errorf("first certificate is unreadable: %w", err)
			}
			continue
		}
		// The leaf is the first non-CA cert; fall back to the first cert.
		if leaf == nil {
			leaf = c
		}
		if !c.IsCA {
			leaf = c
			break
		}
	}
	if leaf == nil {
		return ParsedCert{}, errNoCert
	}
	return fromX509(leaf, source), nil
}

func fromX509(c *x509.Certificate, source string) ParsedCert {
	self := c.Issuer.String() == c.Subject.String()
	return ParsedCert{
		Source:     source,
		Subject:    c.Subject.String(),
		Issuer:     c.Issuer.String(),
		DNSNames:   c.DNSNames,
		NotBefore:  c.NotBefore,
		NotAfter:   c.NotAfter,
		IsCA:       c.IsCA,
		SelfSigned: self,
		Raw:        c,
	}
}

// ParseTLSSecret decodes tls.crt from a kubernetes.io/tls secret.
func ParseTLSSecret(s Secret) (ParsedCert, error) {
	if s.Data.TLSCrt == "" {
		return ParsedCert{}, errNoCert
	}
	raw, err := base64.StdEncoding.DecodeString(s.Data.TLSCrt)
	if err != nil {
		return ParsedCert{}, err
	}
	return ParseCertPEM(raw, "secret/"+s.Metadata.Namespace+"/"+s.Metadata.Name)
}

type certErr string

func (e certErr) Error() string { return string(e) }

const errNoCert = certErr("no certificate found")

// FetchEdgeCert connects to host:port over TLS and returns the served leaf cert.
// serverName drives SNI. A short timeout keeps scans fast.
func FetchEdgeCert(dial func(host string, port int, serverName string, timeout time.Duration) (*x509.Certificate, error),
	host string, port int, timeout time.Duration) (ParsedCert, error) {
	c, err := dial(host, port, host, timeout)
	if err != nil {
		return ParsedCert{}, err
	}
	return fromX509(c, "edge:"+host), nil
}
