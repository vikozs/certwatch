package rules

import (
	"fmt"
	"sort"
	"time"

	"github.com/vikozs/certwatch/internal/model"
)

// Config carries thresholds a rule may need.
type Config struct {
	WarnDays     int  // days-left threshold for WARNING
	CriticalDays int  // days-left threshold for CRITICAL
	EdgeProbed   bool // whether edge certs are available
}

func DefaultConfig() Config { return Config{WarnDays: 30, CriticalDays: 7} }

// Rule inspects state and appends findings. Pure: no I/O.
type Rule interface {
	ID() string
	Summary() string
	Check(st model.State, cfg Config) []model.Finding
}

var registry []Rule

func register(r Rule) { registry = append(registry, r) }

func All() []Rule {
	out := append([]Rule(nil), registry...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID() < out[j].ID() })
	return out
}

func Run(st model.State, cfg Config, only map[string]bool) []model.Finding {
	var out []model.Finding
	for _, r := range All() {
		if len(only) > 0 && !only[r.ID()] {
			continue
		}
		for _, f := range r.Check(st, cfg) {
			f.Rule = r.ID()
			f.SeverityStr = f.Severity.String()
			out = append(out, f)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return out[i].Severity > out[j].Severity
		}
		return out[i].Object < out[j].Object
	})
	return out
}

func init() {
	register(secretExpiry{})
	register(edgeExpiry{})
	register(edgeMismatch{})
	register(hostNotCovered{})
	register(embeddedRouteCert{})
	register(cmNotReady{})
	register(selfSignedAtEdge{})
	register(orphanedTLSSecret{})
}

func days(n int) *int { return &n }

// ---------- 1. secret cert expiry ----------

type secretExpiry struct{}

func (secretExpiry) ID() string      { return "secret-cert-expiry" }
func (secretExpiry) Summary() string { return "TLS secret certificate is expiring or expired" }

func (secretExpiry) Check(st model.State, cfg Config) []model.Finding {
	var out []model.Finding
	for key, c := range st.ParsedSecrets {
		d := c.DaysLeft(st.Now)
		sev, hit := level(c, st.Now, cfg)
		if !hit {
			continue
		}
		title := fmt.Sprintf("Certificate expires in %d days", d)
		if c.Expired(st.Now) {
			title = fmt.Sprintf("Certificate EXPIRED %d days ago", -d)
		}
		out = append(out, model.Finding{
			Object: "secret/" + key, Severity: sev, Title: title,
			Detail:   fmt.Sprintf("Subject %s, issuer %s, notAfter %s.", short(c.Subject), short(c.Issuer), c.NotAfter.Format("2006-01-02")),
			Evidence: []string{"SANs: " + join(c.DNSNames)},
			Remedy:   "Renew the certificate (cert-manager will do this automatically if it manages this secret; otherwise rotate it manually) before the router or edge serves an expired cert.",
			DaysLeft: days(d),
		})
	}
	return out
}

// ---------- 2. edge cert expiry (what's actually served) ----------

type edgeExpiry struct{}

func (edgeExpiry) ID() string      { return "edge-cert-expiry" }
func (edgeExpiry) Summary() string { return "The certificate served at the public edge is expiring" }

func (edgeExpiry) Check(st model.State, cfg Config) []model.Finding {
	var out []model.Finding
	for host, c := range st.EdgeCerts {
		d := c.DaysLeft(st.Now)
		sev, hit := level(c, st.Now, cfg)
		if !hit {
			continue
		}
		title := fmt.Sprintf("Edge cert for %s expires in %d days", host, d)
		if c.Expired(st.Now) {
			title = fmt.Sprintf("Edge cert for %s is EXPIRED", host)
		}
		out = append(out, model.Finding{
			Object: "edge/" + host, Host: host, Severity: sev, Title: title,
			Detail: fmt.Sprintf("This is the certificate a browser actually receives for %s. "+
				"Where TLS is terminated externally (e.g. a NetScaler in front of the router), "+
				"this cert lives on that device, not in the cluster - renewing a cluster Secret "+
				"will NOT update it.", host),
			Evidence: []string{"issuer: " + short(c.Issuer), "notAfter: " + c.NotAfter.Format("2006-01-02")},
			Remedy:   "Renew on whichever component terminates public TLS for this host. If that is the external load balancer, the fix is there, not in Kubernetes.",
			DaysLeft: days(d),
		})
	}
	return out
}

// ---------- 3. edge vs cluster mismatch ----------

type edgeMismatch struct{}

func (edgeMismatch) ID() string { return "edge-cluster-mismatch" }
func (edgeMismatch) Summary() string {
	return "Edge serves a different cert than the cluster secret for the same host"
}

func (edgeMismatch) Check(st model.State, cfg Config) []model.Finding {
	if !cfg.EdgeProbed {
		return nil
	}
	var out []model.Finding
	for _, r := range st.Routes {
		host := r.Spec.Host
		edge, ok := st.EdgeCerts[host]
		if !ok {
			continue
		}
		// Find the cluster-side cert this route would present: embedded, or the
		// secret a matching cert-manager Certificate targets.
		clusterCert, src, found := clusterCertForRoute(st, r)
		if !found {
			continue
		}
		if edge.NotAfter.Equal(clusterCert.NotAfter) && edge.Subject == clusterCert.Subject {
			continue // same cert, all good
		}
		out = append(out, model.Finding{
			Object: "route/" + r.Metadata.Namespace + "/" + r.Metadata.Name, Host: host,
			Severity: model.SevWarning,
			Title:    "Edge cert differs from the cluster's cert for this host",
			Detail: "The certificate served at the edge does not match the one the cluster " +
				"holds for this host. Usual cause: the cluster secret was renewed but the " +
				"external terminator still serves the old cert, or vice versa.",
			Evidence: []string{
				fmt.Sprintf("edge notAfter %s (issuer %s)", edge.NotAfter.Format("2006-01-02"), short(edge.Issuer)),
				fmt.Sprintf("%s notAfter %s (issuer %s)", src, clusterCert.NotAfter.Format("2006-01-02"), short(clusterCert.Issuer)),
			},
			Remedy: "Reconcile the two: push the current cluster cert to the edge terminator, or update the cluster to match what the edge should serve.",
		})
	}
	return out
}

// ---------- 4. host not covered by its cert ----------

type hostNotCovered struct{}

func (hostNotCovered) ID() string      { return "host-not-covered" }
func (hostNotCovered) Summary() string { return "Route/Ingress host is not in its certificate's SANs" }

func (hostNotCovered) Check(st model.State, cfg Config) []model.Finding {
	var out []model.Finding
	for _, r := range st.Routes {
		host := r.Spec.Host
		if host == "" || r.Termination() == "passthrough" {
			continue // passthrough: backend owns the cert
		}
		c, src, found := clusterCertForRoute(st, r)
		if !found {
			continue
		}
		if c.CoversHost(host) {
			continue
		}
		out = append(out, model.Finding{
			Object: "route/" + r.Metadata.Namespace + "/" + r.Metadata.Name, Host: host,
			Severity: model.SevCritical,
			Title:    "Certificate does not cover the route host",
			Detail: fmt.Sprintf("Route serves %s but its certificate (%s) has no matching SAN. "+
				"Browsers will show a name-mismatch error.", host, src),
			Evidence: []string{"host: " + host, "cert SANs: " + join(c.DNSNames)},
			Remedy:   "Issue a certificate whose SANs include this host, or a wildcard that covers it.",
		})
	}
	// Ingress
	for _, ing := range st.Ingresses {
		for _, t := range ing.Spec.TLS {
			c, ok := st.CertForSecret(ing.Metadata.Namespace, t.SecretName)
			if !ok {
				continue
			}
			for _, h := range t.Hosts {
				if c.CoversHost(h) {
					continue
				}
				out = append(out, model.Finding{
					Object: "ingress/" + ing.Metadata.Namespace + "/" + ing.Metadata.Name, Host: h,
					Severity: model.SevCritical,
					Title:    "TLS secret does not cover the ingress host",
					Detail:   fmt.Sprintf("Ingress serves %s via secret %s, whose cert has no matching SAN.", h, t.SecretName),
					Evidence: []string{"host: " + h, "cert SANs: " + join(c.DNSNames)},
					Remedy:   "Issue a certificate covering this host into the referenced secret.",
				})
			}
		}
	}
	return out
}

// ---------- 5. embedded cert in Route (policy) ----------

type embeddedRouteCert struct{}

func (embeddedRouteCert) ID() string { return "embedded-route-cert" }
func (embeddedRouteCert) Summary() string {
	return "Route embeds a certificate inline (often unwanted when TLS terminates externally)"
}

func (embeddedRouteCert) Check(st model.State, cfg Config) []model.Finding {
	var out []model.Finding
	for _, r := range st.Routes {
		if !r.HasEmbeddedCert() {
			continue
		}
		var dl *int
		var extra []string
		if c, src, ok := clusterCertForRoute(st, r); ok && src == "route embedded cert" {
			d := c.DaysLeft(st.Now)
			dl = days(d)
			extra = append(extra, fmt.Sprintf("embedded cert notAfter %s (%d days)", c.NotAfter.Format("2006-01-02"), d))
		}
		out = append(out, model.Finding{
			Object: "route/" + r.Metadata.Namespace + "/" + r.Metadata.Name, Host: r.Spec.Host,
			Severity: model.SevWarning,
			Title:    "Route carries an inline certificate",
			Detail: "This Route has a certificate embedded in its spec.tls.certificate. Where public " +
				"TLS is terminated by an external device before traffic reaches the router, Routes " +
				"should carry no embedded cert (edge/Redirect with no cert). An inline cert here is " +
				"an unmanaged expiry risk that no cert-manager or edge renewal will touch.",
			Evidence: append([]string{"termination: " + r.Termination()}, extra...),
			Remedy:   "If the edge terminates TLS, remove the embedded certificate and let the Route be edge/Redirect with no cert. If the router terminates TLS, move the cert to a managed Secret instead of inlining it.",
			DaysLeft: dl,
		})
	}
	return out
}

// ---------- 6. cert-manager Certificate not Ready ----------

type cmNotReady struct{}

func (cmNotReady) ID() string      { return "certmanager-not-ready" }
func (cmNotReady) Summary() string { return "cert-manager Certificate is not in a Ready state" }

func (cmNotReady) Check(st model.State, cfg Config) []model.Finding {
	var out []model.Finding
	for _, cm := range st.Certificates {
		ready, reason, msg := readyCond(cm)
		if ready {
			continue
		}
		out = append(out, model.Finding{
			Object:   "certificate/" + cm.Metadata.Namespace + "/" + cm.Metadata.Name,
			Severity: model.SevWarning,
			Title:    "cert-manager Certificate is not Ready",
			Detail:   fmt.Sprintf("Reason: %s. %s", reason, msg),
			Evidence: []string{"secretName: " + cm.Spec.SecretName, "issuer: " + cm.Spec.IssuerRef.Kind + "/" + cm.Spec.IssuerRef.Name},
			Remedy:   "Check the Certificate, CertificateRequest and Order/Challenge objects for the issuance failure (often ACME challenge, DNS, or issuer misconfiguration).",
		})
	}
	return out
}

// ---------- 7. self-signed at edge ----------

type selfSignedAtEdge struct{}

func (selfSignedAtEdge) ID() string      { return "self-signed-at-edge" }
func (selfSignedAtEdge) Summary() string { return "Public edge is serving a self-signed certificate" }

func (selfSignedAtEdge) Check(st model.State, cfg Config) []model.Finding {
	var out []model.Finding
	for host, c := range st.EdgeCerts {
		if !c.SelfSigned {
			continue
		}
		out = append(out, model.Finding{
			Object: "edge/" + host, Host: host, Severity: model.SevCritical,
			Title:  "Self-signed certificate served publicly",
			Detail: fmt.Sprintf("The certificate served for %s is self-signed. Public clients will reject it. "+
				"This often means the intended cert failed to load and a default/fallback is being served.", host),
			Evidence: []string{"subject == issuer: " + short(c.Subject)},
			Remedy:   "Ensure the correct certificate is loaded on whatever terminates TLS for this host.",
		})
	}
	return out
}

// ---------- 8. orphaned TLS secret ----------

type orphanedTLSSecret struct{}

func (orphanedTLSSecret) ID() string { return "orphaned-tls-secret" }
func (orphanedTLSSecret) Summary() string {
	return "TLS secret is referenced by nothing (informational)"
}

func (orphanedTLSSecret) Check(st model.State, cfg Config) []model.Finding {
	used := map[string]bool{}
	for _, ing := range st.Ingresses {
		for _, t := range ing.Spec.TLS {
			used[ing.Metadata.Namespace+"/"+t.SecretName] = true
		}
	}
	for _, cm := range st.Certificates {
		used[cm.Metadata.Namespace+"/"+cm.Spec.SecretName] = true
	}
	var out []model.Finding
	for key, c := range st.ParsedSecrets {
		if used[key] {
			continue
		}
		// Only report if it's still valid-ish; expired orphans are covered elsewhere.
		if c.Expired(st.Now) {
			continue
		}
		out = append(out, model.Finding{
			Object: "secret/" + key, Severity: model.SevInfo,
			Title:  "TLS secret not referenced by any Ingress or Certificate",
			Detail: "No Ingress TLS block and no cert-manager Certificate references this secret. It may be used by a Route or external process, or it may be dead.",
			Remedy: "Confirm whether anything consumes it; if not, remove it during cleanup.",
		})
	}
	return out
}

// ---------- helpers ----------

func level(c model.ParsedCert, now time.Time, cfg Config) (model.Severity, bool) {
	if c.Expired(now) {
		return model.SevCritical, true
	}
	d := c.DaysLeft(now)
	if d <= cfg.CriticalDays {
		return model.SevCritical, true
	}
	if d <= cfg.WarnDays {
		return model.SevWarning, true
	}
	return model.SevInfo, false
}

// clusterCertForRoute returns the cert the cluster associates with a Route:
// the embedded cert if present, else a cert-manager-managed secret whose
// Certificate DNSNames include the route host.
func clusterCertForRoute(st model.State, r model.Route) (model.ParsedCert, string, bool) {
	if r.HasEmbeddedCert() {
		if c, err := model.ParseCertPEM([]byte(r.Spec.TLS.Certificate), "route embedded cert"); err == nil {
			return c, "route embedded cert", true
		}
	}
	host := r.Spec.Host
	for _, cm := range st.Certificates {
		covers := cm.Spec.CommonName == host
		for _, dn := range cm.Spec.DNSNames {
			if dn == host {
				covers = true
			}
		}
		if !covers {
			continue
		}
		if c, ok := st.CertForSecret(cm.Metadata.Namespace, cm.Spec.SecretName); ok {
			return c, "secret/" + cm.Metadata.Namespace + "/" + cm.Spec.SecretName, true
		}
	}
	return model.ParsedCert{}, "", false
}

func readyCond(cm model.CMCertificate) (bool, string, string) {
	for _, c := range cm.Status.Conditions {
		if c.Type == "Ready" {
			return c.Status == "True", c.Reason, c.Message
		}
	}
	return false, "Unknown", "no Ready condition present"
}

func short(s string) string {
	if len(s) > 60 {
		return s[:57] + "..."
	}
	return s
}

func join(ss []string) string {
	if len(ss) == 0 {
		return "(none)"
	}
	out := ""
	for i, s := range ss {
		if i > 0 {
			out += ", "
		}
		out += s
	}
	return out
}
