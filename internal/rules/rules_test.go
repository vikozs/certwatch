package rules

import (
	"testing"
	"time"

	"github.com/vikozs/certwatch/internal/collect"
	"github.com/vikozs/certwatch/internal/model"
)

// fixtureTime matches "base" in hack/genfixtures.go.
var fixtureTime = time.Date(2026, 8, 6, 12, 0, 0, 0, time.UTC)

func load(t *testing.T) model.State {
	t.Helper()
	st, err := collect.Collect(collect.DirSource{Dir: "../../testdata/basic"}, collect.Options{}, func(string) {})
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	st.Now = fixtureTime
	return st
}

func run(t *testing.T) []model.Finding {
	return Run(load(t), DefaultConfig(), nil)
}

func byRule(fs []model.Finding, id string) []model.Finding {
	var out []model.Finding
	for _, f := range fs {
		if f.Rule == id {
			out = append(out, f)
		}
	}
	return out
}

func TestSecretExpiryDetectsSoonAndExpired(t *testing.T) {
	fs := byRule(run(t), "secret-cert-expiry")
	// api-tls (5d, warn/crit), old-tls (expired, crit). wildcard(200d) and
	// mismatch(100d) and unused(90d) should NOT fire.
	got := map[string]model.Severity{}
	for _, f := range fs {
		got[f.Object] = f.Severity
	}
	if _, ok := got["secret/legacy/old-tls"]; !ok {
		t.Error("expected expired secret to be flagged")
	}
	if got["secret/legacy/old-tls"] != model.SevCritical {
		t.Error("expired secret should be CRITICAL")
	}
	if _, ok := got["secret/payments/api-tls"]; !ok {
		t.Error("expected 5-day secret to be flagged")
	}
	if _, ok := got["secret/payments/wildcard-tls"]; ok {
		t.Error("200-day wildcard should NOT be flagged")
	}
}

func TestHostNotCovered(t *testing.T) {
	fs := byRule(run(t), "host-not-covered")
	// portal.example.com route -> mismatch-tls (covers other.*) : not covered.
	// web.example.com ingress -> mismatch-tls : not covered.
	hosts := map[string]bool{}
	for _, f := range fs {
		hosts[f.Host] = true
	}
	if !hosts["portal.example.com"] {
		t.Error("expected portal host to be flagged as not covered")
	}
	if !hosts["web.example.com"] {
		t.Error("expected web ingress host to be flagged as not covered")
	}
	// shop.example.com is covered by the wildcard -> must NOT appear.
	if hosts["shop.example.com"] {
		t.Error("wildcard-covered host must not be flagged")
	}
}

func TestWildcardCoversSubdomain(t *testing.T) {
	c := model.ParsedCert{DNSNames: []string{"*.example.com"}}
	if !c.CoversHost("shop.example.com") {
		t.Error("wildcard should cover one label")
	}
	if c.CoversHost("a.b.example.com") {
		t.Error("wildcard must not cover two labels")
	}
	if c.CoversHost("example.com") {
		t.Error("wildcard must not cover the bare domain")
	}
}

func TestEmbeddedRouteCert(t *testing.T) {
	fs := byRule(run(t), "embedded-route-cert")
	found := false
	for _, f := range fs {
		if f.Object == "route/legacy/embedded" {
			found = true
		}
	}
	if !found {
		t.Error("expected embedded-cert route to be flagged")
	}
}

func TestCertManagerNotReady(t *testing.T) {
	fs := byRule(run(t), "certmanager-not-ready")
	found := false
	for _, f := range fs {
		if f.Object == "certificate/apps/broken-cert" {
			found = true
		}
	}
	if !found {
		t.Error("expected not-Ready cert-manager Certificate to be flagged")
	}
}

func TestOrphanedTLSSecret(t *testing.T) {
	fs := byRule(run(t), "orphaned-tls-secret")
	found := false
	for _, f := range fs {
		if f.Object == "secret/orphans/unused-tls" {
			found = true
		}
	}
	if !found {
		t.Error("expected unused secret to be flagged as orphaned")
	}
}

// The whole point of certwatch: it is read-only. Guard that no rule ever
// emits a remedy that tells the user to disable verification or that certwatch
// itself changes anything.
func TestNoRuleSuggestsInsecureShortcut(t *testing.T) {
	for _, f := range run(t) {
		for _, bad := range []string{"InsecureSkipVerify", "--insecure", "disable verification"} {
			if contains(f.Remedy, bad) {
				t.Errorf("rule %s suggests insecure shortcut: %q", f.Rule, f.Remedy)
			}
		}
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (indexOf(s, sub) >= 0)
}
func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
