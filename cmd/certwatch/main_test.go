package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vikozs/certwatch/internal/output"
)

const dump = "../../testdata/basic"

func cli(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	output.Color = false
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func write(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestScanTableAndJSON(t *testing.T) {
	code, out, _ := cli(t, "scan", "--from", dump)
	if code != exitOK || !strings.Contains(out, "route/apps/portal") {
		t.Fatalf("code %d, output:\n%s", code, out)
	}
	code, out, _ = cli(t, "scan", "--from", dump, "-o", "json")
	var got struct {
		Complete   bool     `json:"complete"`
		NotChecked []string `json:"not_checked"`
		Findings   []any    `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil || code != exitOK || !got.Complete || got.NotChecked == nil || len(got.Findings) == 0 {
		t.Fatalf("code %d, err %v, output:\n%s", code, err, out)
	}
}

func TestBadCommandLines(t *testing.T) {
	for _, args := range [][]string{
		{}, {"nope"}, {"scan", "--nope"}, {"scan", "extra", "--fail-on", "warning"},
		{"scan", "--fail-on", "warn"}, {"scan", "-o", "yaml"}, {"scan", "--rule", "secret-expiry"},
		{"scan", "--warn-days", "3"}, {"scan", "--edge-port", "0"},
	} {
		if code, out, errb := cli(t, args...); code != exitUsage || out != "" || errb == "" {
			t.Errorf("%v: code %d, stdout %q, stderr %q", args, code, out, errb)
		}
	}
}

func TestWrongDirectoryIsAnError(t *testing.T) {
	file := filepath.Join(t.TempDir(), "f")
	write(t, filepath.Dir(file), "f", "")
	for _, dir := range []string{filepath.Join(t.TempDir(), "typo"), t.TempDir(), file} {
		if code, out, errb := cli(t, "scan", "--from", dir); code != exitIncomplete || out != "" || !strings.Contains(errb, "error:") {
			t.Errorf("%s: code %d, stdout %q, stderr %q", dir, code, out, errb)
		}
	}
}

func TestMissingOrBrokenSourceIsNeverClean(t *testing.T) {
	d := t.TempDir()
	write(t, d, "ingresses.json", `{"items":[]}`)
	write(t, d, "secrets.json", "") // what a failed redirect leaves behind
	code, out, _ := cli(t, "scan", "--from", d)
	if code != exitIncomplete || !strings.Contains(out, "INCOMPLETE") || !strings.Contains(out, "secrets") {
		t.Fatalf("code %d, output:\n%s", code, out)
	}
	if code, _, _ := cli(t, "scan", "--from", d, "--allow-incomplete"); code != exitOK {
		t.Errorf("--allow-incomplete: code %d", code)
	}
	if _, out, _ := cli(t, "scan", "--from", d, "-o", "json"); !strings.Contains(out, `"complete": false`) {
		t.Errorf("json hides the gap:\n%s", out)
	}
	// Routes and cert-manager are optional: noted, but not incomplete.
	write(t, d, "secrets.json", `{"items":[]}`)
	code, out, errb := cli(t, "scan", "--from", d)
	if code != exitOK || !strings.Contains(out, "No certificate issues found.") || !strings.Contains(errb, "routes") {
		t.Errorf("code %d, stdout %q, stderr %q", code, out, errb)
	}
}

func TestFailOn(t *testing.T) {
	if code, _, _ := cli(t, "scan", "--from", dump, "--fail-on", "Critical"); code != exitFindings {
		t.Errorf("code %d", code)
	}
	if code, _, _ := cli(t, "scan", "--from", dump, "--fail-on", "critical", "--rule", "certmanager-not-ready"); code != exitOK {
		t.Errorf("a warning must not trip --fail-on critical: code %d", code)
	}
}

// A stub oc that serves one failure per case.
func TestLiveCluster(t *testing.T) {
	d := t.TempDir()
	oc := filepath.Join(d, "oc")
	script := func(body string) {
		if err := os.WriteFile(oc, []byte("#!/bin/sh\necho \"$*\" >> "+d+"/calls\n"+body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	script(`case "$2" in routes*|certificates*) echo "error: the server doesn't have a resource type" >&2; exit 1;; esac; echo '{"items":[]}'`)
	if code, out, errb := cli(t, "scan", "--kubectl", oc); code != exitOK {
		t.Errorf("missing optional APIs: code %d, %s%s", code, out, errb)
	}
	calls, _ := os.ReadFile(filepath.Join(d, "calls"))
	for _, want := range []string{"routes.route.openshift.io", "certificates.cert-manager.io", "get secrets --all-namespaces -o json --field-selector type=kubernetes.io/tls"} {
		if !strings.Contains(string(calls), want) {
			t.Errorf("no call with %q in:\n%s", want, calls)
		}
	}
	script(`case "$2" in secrets) echo "Error from server (Forbidden): no" >&2; exit 1;; esac; echo '{"items":[]}'`)
	if code, out, _ := cli(t, "scan", "--kubectl", oc); code != exitIncomplete || !strings.Contains(out, "Forbidden") {
		t.Errorf("forbidden secrets: code %d, %s", code, out)
	}
	script(`echo "connection refused" >&2; exit 1`)
	if code, out, errb := cli(t, "scan", "--kubectl", oc); code != exitIncomplete || out != "" || !strings.Contains(errb, "error:") {
		t.Errorf("dead cluster: code %d, stdout %q, stderr %q", code, out, errb)
	}
}
