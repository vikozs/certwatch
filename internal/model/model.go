// Package model holds the minimal Kubernetes/OpenShift types certwatch reads
// and the diagnosis types its rules produce.
//
// Like pvdoctor, certwatch does NOT depend on client-go. It reads a handful of
// fields from `kubectl get ... -o json` and parses certificates with crypto/x509
// from the standard library. Small binary, no version skew, nothing to deploy.
package model

import (
	"crypto/x509"
	"time"
)

// ---------- Kubernetes subset ----------

type ObjectMeta struct {
	Name        string            `json:"name"`
	Namespace   string            `json:"namespace,omitempty"`
	Labels      map[string]string `json:"labels,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

// OpenShift Route.
type Route struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     struct {
		Host string `json:"host"`
		Path string `json:"path,omitempty"`
		To   struct {
			Name string `json:"name"`
		} `json:"to"`
		Port *struct {
			TargetPort any `json:"targetPort"`
		} `json:"port,omitempty"`
		TLS *struct {
			Termination                   string `json:"termination"` // edge|reencrypt|passthrough
			InsecureEdgeTerminationPolicy string `json:"insecureEdgeTerminationPolicy,omitempty"`
			Certificate                   string `json:"certificate,omitempty"`
			Key                           string `json:"key,omitempty"`
			CACertificate                 string `json:"caCertificate,omitempty"`
			DestinationCACertificate      string `json:"destinationCACertificate,omitempty"`
		} `json:"tls,omitempty"`
	} `json:"spec"`
	Status struct {
		Ingress []struct {
			Host       string `json:"host"`
			RouterName string `json:"routerName"`
		} `json:"ingress,omitempty"`
	} `json:"status"`
}

func (r Route) Termination() string {
	if r.Spec.TLS == nil {
		return "" // plain HTTP
	}
	return r.Spec.TLS.Termination
}

func (r Route) HasEmbeddedCert() bool {
	return r.Spec.TLS != nil && r.Spec.TLS.Certificate != ""
}

// Kubernetes Ingress (subset).
type Ingress struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     struct {
		TLS []struct {
			Hosts      []string `json:"hosts"`
			SecretName string   `json:"secretName"`
		} `json:"tls,omitempty"`
		Rules []struct {
			Host string `json:"host"`
		} `json:"rules,omitempty"`
	} `json:"spec"`
}

// Kubernetes TLS Secret.
type Secret struct {
	Metadata ObjectMeta        `json:"metadata"`
	Type     string            `json:"type"`
	Data     map[string]string `json:"data,omitempty"` // base64 (tls.crt, tls.key)
}

// cert-manager Certificate (subset). Read as unstructured; fields optional.
type CMCertificate struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     struct {
		SecretName  string   `json:"secretName"`
		DNSNames    []string `json:"dnsNames,omitempty"`
		CommonName  string   `json:"commonName,omitempty"`
		IssuerRef   struct {
			Name string `json:"name"`
			Kind string `json:"kind"`
		} `json:"issuerRef"`
		RenewBefore string `json:"renewBefore,omitempty"`
	} `json:"spec"`
	Status struct {
		NotAfter   *time.Time `json:"notAfter,omitempty"`
		NotBefore  *time.Time `json:"notBefore,omitempty"`
		RenewalTime *time.Time `json:"renewalTime,omitempty"`
		Conditions []struct {
			Type    string `json:"type"`
			Status  string `json:"status"`
			Reason  string `json:"reason"`
			Message string `json:"message"`
		} `json:"conditions,omitempty"`
	} `json:"status"`
}

// ---------- parsed certificate ----------

// ParsedCert is a certificate certwatch has decoded and wants to reason about,
// whatever its source (a Secret, an embedded Route cert, or the live edge).
type ParsedCert struct {
	Source    string // "secret/ns/name", "route/ns/name#embedded", "edge:host:443"
	Subject   string
	Issuer    string
	DNSNames  []string
	NotBefore time.Time
	NotAfter  time.Time
	IsCA      bool
	SelfSigned bool
	Raw       *x509.Certificate
}

func (c ParsedCert) DaysLeft(now time.Time) int {
	return int(c.NotAfter.Sub(now).Hours() / 24)
}

func (c ParsedCert) Expired(now time.Time) bool  { return now.After(c.NotAfter) }
func (c ParsedCert) NotYetValid(now time.Time) bool { return now.Before(c.NotBefore) }

// CoversHost reports whether the cert's SANs (or CN fallback) match host,
// honouring a single leading wildcard label.
func (c ParsedCert) CoversHost(host string) bool {
	names := c.DNSNames
	if len(names) == 0 && c.Subject != "" {
		names = []string{cnOf(c.Subject)}
	}
	for _, n := range names {
		if matchHost(n, host) {
			return true
		}
	}
	return false
}

// ---------- state ----------

type State struct {
	Now          time.Time
	Routes       []Route
	Ingresses    []Ingress
	Secrets      []Secret
	Certificates []CMCertificate
	// ParsedSecrets maps "ns/name" -> parsed leaf cert from that TLS secret.
	ParsedSecrets map[string]ParsedCert
	// EdgeCerts maps host -> cert served at the public edge (from --probe-edge).
	EdgeCerts map[string]ParsedCert
	// EdgeErrors maps host -> why the edge probe failed.
	EdgeErrors map[string]string
}

func (s State) Secret(ns, name string) (Secret, bool) {
	for _, sec := range s.Secrets {
		if sec.Metadata.Namespace == ns && sec.Metadata.Name == name {
			return sec, true
		}
	}
	return Secret{}, false
}

func (s State) CertForSecret(ns, name string) (ParsedCert, bool) {
	c, ok := s.ParsedSecrets[ns+"/"+name]
	return c, ok
}

// ---------- diagnosis ----------

type Severity int

const (
	SevInfo Severity = iota
	SevWarning
	SevCritical
)

func (s Severity) String() string {
	switch s {
	case SevCritical:
		return "CRITICAL"
	case SevWarning:
		return "WARNING"
	default:
		return "INFO"
	}
}

type Finding struct {
	Rule        string   `json:"rule"`
	Object      string   `json:"object"`
	Host        string   `json:"host,omitempty"`
	Title       string   `json:"title"`
	Severity    Severity `json:"-"`
	SeverityStr string   `json:"severity"`
	Detail      string   `json:"detail"`
	Evidence    []string `json:"evidence,omitempty"`
	Remedy      string   `json:"remedy,omitempty"`
	DaysLeft    *int     `json:"days_left,omitempty"`
}
