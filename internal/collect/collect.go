// Package collect gathers Routes, Ingresses, TLS Secrets and cert-manager
// Certificates, and optionally probes the live public edge for the cert
// actually being served.
package collect

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/vikozs/certwatch/internal/model"
)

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
	if k.Context != "" {
		args = append(args, "--context", k.Context)
	}
	cmd := exec.Command(bin, args...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		// Missing CRDs (routes/certificates) are not fatal.
		msg := stderr.String()
		if strings.Contains(msg, "the server doesn't have a resource type") ||
			strings.Contains(msg, "NotFound") {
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
		return []byte(`{"items":[]}`), nil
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

func get[T any](s Source, resource string, warn func(string)) []T {
	b, err := s.Get(resource)
	if err != nil {
		warn(fmt.Sprintf("could not read %s: %v", resource, err))
		return nil
	}
	items, err := decode[T](b)
	if err != nil {
		warn(fmt.Sprintf("could not parse %s: %v", resource, err))
		return nil
	}
	return items
}

// Options controls collection.
type Options struct {
	ProbeEdge   bool
	EdgePort    int
	EdgeTimeout time.Duration
}

func Collect(s Source, opt Options, warn func(string)) (model.State, error) {
	st := model.State{
		Now:           time.Now().UTC(),
		ParsedSecrets: map[string]model.ParsedCert{},
		EdgeCerts:     map[string]model.ParsedCert{},
		EdgeErrors:    map[string]string{},
	}
	st.Routes = get[model.Route](s, "routes", warn)
	st.Ingresses = get[model.Ingress](s, "ingresses", warn)
	st.Secrets = get[model.Secret](s, "secrets", warn)
	st.Certificates = get[model.CMCertificate](s, "certificates", warn)

	// Parse every kubernetes.io/tls secret once.
	for _, sec := range st.Secrets {
		if sec.Type != "kubernetes.io/tls" {
			continue
		}
		pc, err := model.ParseTLSSecret(sec)
		if err != nil {
			continue
		}
		st.ParsedSecrets[sec.Metadata.Namespace+"/"+sec.Metadata.Name] = pc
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
	for _, r := range st.Routes {
		if h := r.Spec.Host; h != "" && !seen[h] {
			seen[h] = true
			hosts = append(hosts, h)
		}
	}
	for _, ing := range st.Ingresses {
		for _, t := range ing.Spec.TLS {
			for _, h := range t.Hosts {
				if h != "" && !seen[h] {
					seen[h] = true
					hosts = append(hosts, h)
				}
			}
		}
	}
	for _, h := range hosts {
		pc, err := model.FetchEdgeCert(dialTLS, h, port, opt.EdgeTimeout)
		if err != nil {
			st.EdgeErrors[h] = err.Error()
			continue
		}
		st.EdgeCerts[h] = pc
	}
}

func dialTLS(host string, port int, serverName string, timeout time.Duration) (*x509.Certificate, error) {
	if timeout == 0 {
		timeout = 5 * time.Second
	}
	d := &net.Dialer{Timeout: timeout}
	conn, err := tls.DialWithDialer(d, "tcp", fmt.Sprintf("%s:%d", host, port), &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true, // we inspect the cert ourselves; don't reject it
	})
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	cs := conn.ConnectionState()
	if len(cs.PeerCertificates) == 0 {
		return nil, fmt.Errorf("no peer certificate")
	}
	return cs.PeerCertificates[0], nil
}
