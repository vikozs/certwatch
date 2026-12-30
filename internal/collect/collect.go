// Package collect gathers Routes, Ingresses, TLS Secrets and cert-manager
// Certificates, and optionally probes the live public edge for the cert
// actually being served.
package collect

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/vikozs/certwatch/internal/model"
)

// optional marks resources whose API may legitimately not be installed.
var optional = map[string]bool{"routes": true, "certificates": true}

// errNotInDump reports a resource file absent from an offline dump.
var errNotInDump = errors.New("not in the dump")

type Source interface {
	Get(resource string) ([]byte, error)
	Describe() string
}

// ---------- kubectl / oc ----------

type KubectlSource struct {
	Bin     string
	Context string
}

func (k *KubectlSource) bin() (string, error) {
	if k.Bin != "" {
		return k.Bin, nil
	}
	// Prefer oc: Routes are OpenShift. Fall back to kubectl for Ingress-only.
	for _, c := range []string{"oc", "kubectl"} {
		if p, err := exec.LookPath(c); err == nil {
			k.Bin = p
			return p, nil
		}
	}
	return "", fmt.Errorf("neither oc nor kubectl found on PATH; use --from <dir>")
}

func (k *KubectlSource) Describe() string { return "live cluster" }

func (k *KubectlSource) Get(resource string) ([]byte, error) {
	bin, err := k.bin()
	if err != nil {
		return nil, err
	}
	args := []string{"get", resource, "--all-namespaces", "-o", "json"}
	// Fully qualified names: other operators ship CRDs called "certificates".
	switch resource {
	case "routes":
		args[1] = "routes.route.openshift.io"
	case "certificates":
		args[1] = "certificates.cert-manager.io"
	case "secrets":
		// Never fetch secrets that are not TLS secrets.
		args = append(args, "--field-selector", "type=kubernetes.io/tls")
	}
	if k.Context != "" {
		args = append(args, "--context", k.Context)
	}
	cmd := exec.Command(bin, args...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		// Routes and Certificates come from optional APIs. A cluster without
		// them has none, which is a complete answer. Ingresses and secrets
		// always exist, so any failure there is a real one.
		msg := stderr.String()
		if optional[resource] && (strings.Contains(msg, "the server doesn't have a resource type") ||
			strings.Contains(msg, "NotFound")) {
			return []byte(`{"items":[]}`), nil
		}
		return nil, fmt.Errorf("%s get %s: %v: %s", filepath.Base(bin), resource, err, strings.TrimSpace(msg))
	}
	return out, nil
}

// ---------- offline ----------

type DirSource struct{ Dir string }

func (d DirSource) Describe() string { return "offline dump " + d.Dir }

func (d DirSource) Get(resource string) ([]byte, error) {
	b, err := os.ReadFile(filepath.Join(d.Dir, resource+".json"))
	if os.IsNotExist(err) {
		return nil, errNotInDump
	}
	return b, err
}

// ---------- assembly ----------

type list[T any] struct {
	Items []T `json:"items"`
}

func decode[T any](b []byte) ([]T, error) {
	var l list[T]
	err := json.Unmarshal(b, &l)
	return l.Items, err
}

func get[T any](s Source, resource string, st *model.State, warn func(string)) []T {
	b, err := s.Get(resource)
	if errors.Is(err, errNotInDump) && optional[resource] {
		warn(fmt.Sprintf("no %s.json in the dump, so %s were not checked (fine if this cluster has none)", resource, resource))
		return nil
	}
	if err != nil {
		incomplete(st, warn, fmt.Sprintf("could not read %s: %v", resource, err))
		return nil
	}
	items, err := decode[T](b)
	if err != nil {
		incomplete(st, warn, fmt.Sprintf("could not parse %s: %v", resource, err))
		return nil
	}
	return items
}

func incomplete(st *model.State, warn func(string), msg string) {
	st.Incomplete = append(st.Incomplete, msg)
	warn(msg)
}

// checkDir rejects a path that cannot be a dump, so that a typo in --from is
// an error and not an empty, clean-looking cluster.
func checkDir(dir string) error {
	fi, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	for _, r := range []string{"routes", "ingresses", "secrets", "certificates"} {
		if _, err := os.Stat(filepath.Join(dir, r+".json")); err == nil {
			return nil
		}
	}
	return fmt.Errorf("%s holds none of routes.json, ingresses.json, secrets.json, certificates.json", dir)
}

// Options controls collection.
type Options struct {
	ProbeEdge   bool
	EdgePort    int
	EdgeTimeout time.Duration
}

func Collect(s Source, opt Options, warn func(string)) (model.State, error) {
	st := model.State{
		Now:            time.Now().UTC(),
		ParsedSecrets:  map[string]model.ParsedCert{},
		InvalidSecrets: map[string]string{},
		EdgeCerts:      map[string]model.ParsedCert{},
		EdgeErrors:     map[string]string{},
	}
	if d, ok := s.(DirSource); ok {
		if err := checkDir(d.Dir); err != nil {
			return st, err
		}
	}
	st.Routes = get[model.Route](s, "routes", &st, warn)
	st.Ingresses = get[model.Ingress](s, "ingresses", &st, warn)
	st.Secrets = get[model.Secret](s, "secrets", &st, warn)
	st.Certificates = get[model.CMCertificate](s, "certificates", &st, warn)

	if len(st.Incomplete) == 4 {
		return st, fmt.Errorf("nothing could be read from the %s", s.Describe())
	}

	// Parse every kubernetes.io/tls secret once.
	for _, sec := range st.Secrets {
		if sec.Type != "kubernetes.io/tls" {
			continue
		}
		key := sec.Metadata.Namespace + "/" + sec.Metadata.Name
		pc, err := model.ParseTLSSecret(sec)
		if err != nil {
			st.InvalidSecrets[key] = err.Error()
			continue
		}
		st.ParsedSecrets[key] = pc
	}

	if opt.ProbeEdge {
		probeEdges(&st, opt, warn)
	}
	return st, nil
}

// probeEdges connects to each unique Route/Ingress host and records the served
// leaf certificate. It never verifies the chain (we WANT to inspect even a bad
// cert), and uses a short timeout.
func probeEdges(st *model.State, opt Options, warn func(string)) {
	port := opt.EdgePort
	if port == 0 {
		port = 443
	}
	seen := map[string]bool{}
	hosts := []string{}
	add := func(h string) {
		if h == "" || seen[h] {
			return
		}
		seen[h] = true
		if strings.HasPrefix(h, "*.") {
			// Not a name anyone can connect to.
			incomplete(st, warn, "edge not probed for wildcard host "+h)
			return
		}
		hosts = append(hosts, h)
	}
	for _, r := range st.Routes {
		add(r.Spec.Host)
	}
	for _, ing := range st.Ingresses {
		for i := range ing.Spec.TLS {
			for _, h := range ing.TLSHosts(i) {
				add(h)
			}
		}
	}
	for _, h := range hosts {
		pc, err := model.FetchEdgeCert(dialTLS, h, port, opt.EdgeTimeout)
		if err != nil {
			st.EdgeErrors[h] = err.Error()
			incomplete(st, warn, fmt.Sprintf("edge probe of %s failed: %v", h, err))
			continue
		}
		st.EdgeCerts[h] = pc
	}
}

func dialTLS(host string, port int, serverName string, timeout time.Duration) (*x509.Certificate, error) {
	if timeout == 0 {
		timeout = 5 * time.Second
	}
	// Accept every version and suite Go still implements. An old appliance is
	// exactly where a forgotten certificate lives.
	var suites []uint16
	for _, cs := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		suites = append(suites, cs.ID)
	}
	var leaf *x509.Certificate
	d := &net.Dialer{Timeout: timeout}
	conn, err := tls.DialWithDialer(d, "tcp", net.JoinHostPort(host, strconv.Itoa(port)), &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true, // we inspect the cert ourselves; don't reject it
		MinVersion:         tls.VersionTLS10,
		CipherSuites:       suites,
		// Keep the certificate even if the handshake breaks after it was sent,
		// for example because the server demands a client certificate.
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) > 0 {
				leaf, _ = x509.ParseCertificate(raw[0])
			}
			return nil
		},
	})
	if err == nil {
		conn.Close()
	}
	if leaf != nil {
		return leaf, nil
	}
	if err == nil {
		err = errors.New("no peer certificate")
	}
	return nil, err
}
