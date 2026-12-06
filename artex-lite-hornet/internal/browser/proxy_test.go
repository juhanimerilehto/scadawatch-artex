package browser

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/juhanimerilehto/artex-lite-hornet/internal/scope"
)

// serverOn starts a test server on a specific loopback address, so tests can
// tell an in-scope 127.0.0.1 from an out-of-scope 127.0.0.2.
func serverOn(t *testing.T, ip string, tlsOn bool, h http.Handler) *httptest.Server {
	t.Helper()
	ln, err := net.Listen("tcp", ip+":0")
	if err != nil {
		t.Skipf("cannot listen on %s: %v", ip, err)
	}
	srv := httptest.NewUnstartedServer(h)
	srv.Listener.Close()
	srv.Listener = ln
	if tlsOn {
		srv.StartTLS()
	} else {
		srv.Start()
	}
	t.Cleanup(srv.Close)
	return srv
}

func proxyClient(p *Proxy) *http.Client {
	pu, _ := url.Parse("http://" + p.Addr())
	return &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(pu),
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // test server
	}}
}

func TestProxyEnforcesScope(t *testing.T) {
	hit := func(name string, hits *sync.Map) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Store(name, true)
			io.WriteString(w, "hello from "+name)
		})
	}
	var hits sync.Map
	in := serverOn(t, "127.0.0.1", false, hit("in", &hits))
	inTLS := serverOn(t, "127.0.0.1", true, hit("inTLS", &hits))
	out := serverOn(t, "127.0.0.2", false, hit("out", &hits))
	outTLS := serverOn(t, "127.0.0.2", true, hit("outTLS", &hits))

	gate, err := scope.New(scope.Spec{Mode: scope.ModeLab, Include: []string{"127.0.0.1/32"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := gate.Freeze(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var blocked []string
	p, err := StartProxy(gate, nil, func(target, _ string) { mu.Lock(); blocked = append(blocked, target); mu.Unlock() })
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	c := proxyClient(p)

	for _, tc := range []struct {
		url    string
		status int
		body   string
	}{
		{in.URL, 200, "hello from in"},
		{inTLS.URL, 200, "hello from inTLS"},
		{out.URL, 403, "scope gate"},
	} {
		resp, err := c.Get(tc.url)
		if err != nil {
			t.Fatalf("GET %s: %v", tc.url, err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != tc.status || !strings.Contains(string(b), tc.body) {
			t.Errorf("GET %s = %d %q, want %d containing %q", tc.url, resp.StatusCode, b, tc.status, tc.body)
		}
	}
	// HTTPS to an out-of-scope host fails at CONNECT.
	if _, err := c.Get(outTLS.URL); err == nil {
		t.Error("CONNECT to an out-of-scope host succeeded")
	}
	if _, ok := hits.Load("out"); ok {
		t.Error("out-of-scope plain HTTP server was reached")
	}
	if _, ok := hits.Load("outTLS"); ok {
		t.Error("out-of-scope TLS server was reached")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(blocked) != 2 {
		t.Errorf("deny callbacks = %v, want 2", blocked)
	}
}
