package collect

import (
	"crypto/tls"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/vikozs/certwatch/internal/model"
)

func TestDialTLSReadsOldAndMutualTLSServers(t *testing.T) {
	for name, cfg := range map[string]*tls.Config{
		"modern":     {},
		"tls10":      {MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS10},
		"client-ca":  {ClientAuth: tls.RequireAnyClientCert, MaxVersion: tls.VersionTLS12},
		"rsa-legacy": {MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA}},
	} {
		srv := httptest.NewUnstartedServer(nil)
		srv.TLS = cfg
		srv.StartTLS()
		u, _ := url.Parse(srv.URL)
		port, _ := strconv.Atoi(u.Port())
		c, err := dialTLS(u.Hostname(), port, "example.com", 5*time.Second)
		if err != nil || !c.Equal(srv.Certificate()) {
			t.Errorf("%s: %v", name, err)
		}
		srv.Close()
	}
}

func TestProbeReportsWhatItCouldNotCheck(t *testing.T) {
	st := model.State{EdgeCerts: map[string]model.ParsedCert{}, EdgeErrors: map[string]string{}}
	st.Routes = make([]model.Route, 2)
	st.Routes[0].Spec.Host = "*.apps.example.com"
	st.Routes[1].Spec.Host = "127.0.0.1"
	probeEdges(&st, Options{EdgePort: 1, EdgeTimeout: time.Second}, func(string) {})
	if len(st.Incomplete) != 2 || len(st.EdgeErrors) != 1 {
		t.Errorf("%+v %+v", st.Incomplete, st.EdgeErrors)
	}
}
