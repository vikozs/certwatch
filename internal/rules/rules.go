package rules

import (
	"fmt"
	"sort"
	"strings"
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
	register(unreadableTLSSecret{})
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
		title := validity("Certificate", c, st.Now)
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
		title := validity("Edge cert for "+host, c, st.Now)
		sev, note := edgeSeverity(st, host, sev)
		out = append(out, model.Finding{
			Object: "edge/" + host, Host: host, Severity: sev, Title: title,
			Detail: fmt.Sprintf("This is the certificate a browser actually receives for %s. "+
				"Where TLS is terminated externally (e.g. a NetScaler in front of the router), "+
				"this cert lives on that device, not in the cluster - renewing a cluster Secret "+
				"will NOT update it.", host),
			Evidence: append([]string{"issuer: " + short(c.Issuer), "notAfter: " + c.NotAfter.Format("2006-01-02")}, note...),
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
	compare := func(object, host, src string, cluster model.ParsedCert) {
		edge, ok := st.EdgeCerts[host]
		if !ok || edge.Same(cluster) {
			return
		}
		out = append(out, model.Finding{
			Object: object, Host: host,
			Severity: model.SevWarning,
			Title:    "Edge cert differs from the cluster's cert for this host",
			Detail: "The certificate served at the edge does not match the one the cluster " +
				"holds for this host. Usual cause: the cluster secret was renewed but the " +
				"external terminator still serves the old cert, or vice versa.",
			Evidence: []string{"edge " + describe(edge), src + " " + describe(cluster)},
			Remedy:   "Reconcile the two: push the current cluster cert to the edge terminator, or update the cluster to match what the edge should serve.",
		})
	}
	for _, r := range st.Routes {
		// The cluster-side cert this route would present: embedded, external,
		// or the secret a matching cert-manager Certificate targets.
		if c, src, found := clusterCertForRoute(st, r); found {
			compare("route/"+r.Metadata.Namespace+"/"+r.Metadata.Name, r.Spec.Host, src, c)
		}
	}
	for _, ing := range st.Ingresses {
		ns := ing.Metadata.Namespace
		for i, t := range ing.Spec.TLS {
			c, ok := st.CertForSecret(ns, t.SecretName)
			if !ok {
				continue
			}
			for _, h := range ing.TLSHosts(i) {
				compare("ingress/"+ns+"/"+ing.Metadata.Name, h, "secret/"+ns+"/"+t.SecretName, c)
			}
		}
	}
	return out
}

// describe identifies a certificate precisely enough to tell two reissues with
// the same dates apart.
func describe(c model.ParsedCert) string {
	serial := "?"
	if c.Raw != nil {
		serial = c.Raw.SerialNumber.Text(16)
	}
	return fmt.Sprintf("notAfter %s (issuer %s, serial %s)", c.NotAfter.Format("2006-01-02"), short(c.Issuer), serial)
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
		for i, t := range ing.Spec.TLS {
			c, ok := st.CertForSecret(ing.Metadata.Namespace, t.SecretName)
			if !ok {
				continue
			}
			for _, h := range ing.TLSHosts(i) {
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
	// Edge: what the browser really gets.
	for host, c := range st.EdgeCerts {
		if c.CoversHost(host) {
			continue
		}
		sev, note := edgeSeverity(st, host, model.SevCritical)
		out = append(out, model.Finding{
			Object: "edge/" + host, Host: host,
			Severity: sev,
			Title:    "Certificate served at the edge does not cover this host",
			Detail: fmt.Sprintf("The certificate a browser receives for %s has no matching SAN, so it "+
				"shows a name-mismatch error. Often the terminator has no binding for this host and "+
				"answers with its default certificate.", host),
			Evidence: append([]string{"host: " + host, "cert SANs: " + join(c.DNSNames)}, note...),
			Remedy:   "Bind a certificate that covers this host on whatever terminates public TLS for it.",
		})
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
		sev := model.SevWarning
		title := "Route carries an inline certificate"
		c, err := model.ParseCertPEM([]byte(r.Spec.TLS.Certificate), "route embedded cert")
		if err != nil {
			sev = model.SevCritical
			title = "Route carries an inline certificate that cannot be read"
			extra = append(extra, "parse error: "+err.Error())
		} else {
			d := c.DaysLeft(st.Now)
			dl = days(d)
			extra = append(extra, fmt.Sprintf("embedded cert notAfter %s (%d days)", c.NotAfter.Format("2006-01-02"), d))
			if s, hit := level(c, st.Now, cfg); hit {
				title = validity("Inline Route certificate", c, st.Now)
				if s > sev {
					sev = s
				}
			}
		}
		out = append(out, model.Finding{
			Object: "route/" + r.Metadata.Namespace + "/" + r.Metadata.Name, Host: r.Spec.Host,
			Severity: sev,
			Title:    title,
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
		var dl *int
		if na := cm.Status.NotAfter; na != nil {
			dl = days(model.ParsedCert{NotAfter: *na}.DaysLeft(st.Now))
		}
		out = append(out, model.Finding{
			DaysLeft: dl,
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
		sev, note := edgeSeverity(st, host, model.SevCritical)
		out = append(out, model.Finding{
			Object: "edge/" + host, Host: host, Severity: sev,
			Title: "Self-signed certificate served publicly",
			Detail: fmt.Sprintf("The certificate served for %s is self-signed. Public clients will reject it. "+
				"This often means the intended cert failed to load and a default/fallback is being served.", host),
			Evidence: append([]string{"subject == issuer: " + short(c.Subject)}, note...),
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
	for _, r := range st.Routes {
		if n := r.ExternalCertSecret(); n != "" {
			used[r.Metadata.Namespace+"/"+n] = true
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
			Title:  "TLS secret not referenced by any Ingress, Route or Certificate",
			Detail: "No Ingress TLS block, Route externalCertificate or cert-manager Certificate references this secret. It may be used by a pod, a Gateway or an external process, or it may be dead.",
			Remedy: "Confirm whether anything consumes it; if not, remove it during cleanup.",
		})
	}
	return out
}

// ---------- 9. unreadable TLS secret ----------

type unreadableTLSSecret struct{}

func (unreadableTLSSecret) ID() string { return "unreadable-tls-secret" }
func (unreadableTLSSecret) Summary() string {
	return "TLS secret holds no readable certificate"
}

func (unreadableTLSSecret) Check(st model.State, cfg Config) []model.Finding {
	var out []model.Finding
	for key, why := range st.InvalidSecrets {
		out = append(out, model.Finding{
			Object: "secret/" + key, Severity: model.SevWarning,
			Title: "TLS secret holds no readable certificate",
			Detail: "This secret has type kubernetes.io/tls, but its tls.crt could not be parsed, so " +
				"no expiry or hostname check was possible. Whatever loads it will fail or fall back " +
				"to a default certificate.",
			Evidence: []string{"parse error: " + why},
			Remedy:   "Reissue the certificate into this secret, or delete the secret if nothing uses it.",
		})
	}
	return out
}

// ---------- helpers ----------

// validity phrases the state of a certificate for a title.
func validity(what string, c model.ParsedCert, now time.Time) string {
	d := c.DaysLeft(now)
	switch {
	case c.NotYetValid(now):
		return fmt.Sprintf("%s is not valid until %s", what, c.NotBefore.Format("2006-01-02 15:04 UTC"))
	case c.Expired(now) && now.Sub(c.NotAfter) < 24*time.Hour:
		return what + " EXPIRED less than a day ago"
	case c.Expired(now):
		return fmt.Sprintf("%s EXPIRED %d days ago", what, int(now.Sub(c.NotAfter).Hours()/24))
	case d == 0:
		return what + " expires in less than a day"
	default:
		return fmt.Sprintf("%s expires in %d days", what, d)
	}
}

// edgeSeverity lowers an edge finding to INFO when every Route for the host is
// plain HTTP and no Ingress declares TLS for it: nothing in the cluster promises
// HTTPS there, so port 443 may simply not be in use.
func edgeSeverity(st model.State, host string, sev model.Severity) (model.Severity, []string) {
	plain := false
	for _, r := range st.Routes {
		if r.Spec.Host != host {
			continue
		}
		if r.Spec.TLS != nil {
			return sev, nil
		}
		plain = true
	}
	for _, ing := range st.Ingresses {
		for i := range ing.Spec.TLS {
			for _, h := range ing.TLSHosts(i) {
				if h == host {
					return sev, nil
				}
			}
		}
	}
	if !plain {
		return sev, nil
	}
	return model.SevInfo, []string{"severity lowered: the Route has no TLS configured, so this matters only if an external device terminates TLS for this host"}
}

func level(c model.ParsedCert, now time.Time, cfg Config) (model.Severity, bool) {
	if c.Expired(now) || c.NotYetValid(now) {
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
// the embedded cert, else the secret named in externalCertificate, else the
// secret of a cert-manager Certificate that names the route host.
func clusterCertForRoute(st model.State, r model.Route) (model.ParsedCert, string, bool) {
	if r.HasEmbeddedCert() {
		// If this one is unreadable there is no other: a different cert would
		// answer the wrong question. embedded-route-cert reports it.
		c, err := model.ParseCertPEM([]byte(r.Spec.TLS.Certificate), "route embedded cert")
		return c, "route embedded cert", err == nil
	}
	ns, host := r.Metadata.Namespace, r.Spec.Host
	if n := r.ExternalCertSecret(); n != "" {
		c, ok := st.CertForSecret(ns, n)
		return c, "secret/" + ns + "/" + n, ok
	}
	if host == "" {
		return model.ParsedCert{}, "", false
	}
	// Prefer the Route's own namespace, and an exact name over a wildcard.
	best, bestScore := model.CMCertificate{}, 0
	for _, cm := range st.Certificates {
		if _, ok := st.CertForSecret(cm.Metadata.Namespace, cm.Spec.SecretName); !ok {
			continue
		}
		score := 0
		for _, n := range append([]string{cm.Spec.CommonName}, cm.Spec.DNSNames...) {
			switch {
			case n == "" || !model.MatchHost(n, host):
			case strings.HasPrefix(n, "*."):
				score = max(score, 1)
			default:
				score = max(score, 2)
			}
		}
		if score > 0 && cm.Metadata.Namespace == ns {
			score += 2
		}
		if score > bestScore {
			best, bestScore = cm, score
		}
	}
	if bestScore == 0 {
		return model.ParsedCert{}, "", false
	}
	c, _ := st.CertForSecret(best.Metadata.Namespace, best.Spec.SecretName)
	src := "secret/" + best.Metadata.Namespace + "/" + best.Spec.SecretName
	if best.Metadata.Namespace != ns {
		src += " (matched by name from another namespace)"
	}
	return c, src, true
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
	if r := []rune(s); len(r) > 60 {
		return string(r[:57]) + "..."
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
