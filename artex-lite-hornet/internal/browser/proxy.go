package browser

// Proxy is the browser's only way out. Chrome is started with --proxy-server
// pointing here (loopback forced through it too), and the proxy dials every
// connection through the scope gate. A page can embed anything it likes; an
// out-of-scope subresource, redirect, fetch or WebSocket gets a 403 and never
// leaves the machine. Because CONNECT is tunnelled as-is, no certificate
// authority is needed: evidence comes from Chrome's own network events instead.

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/juhanimerilehto/artex-lite-hornet/internal/ratelimit"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/scope"
)

// DenyFunc is told about each blocked connection.
type DenyFunc func(target, reason string)

// Proxy is a scope-enforcing HTTP forward proxy on a loopback port.
type Proxy struct {
	gate   *scope.Gate
	onDeny DenyFunc
	ln     net.Listener
	srv    *http.Server
	dial   func(ctx context.Context, network, addr string) (net.Conn, error)
	tr     *http.Transport

	mu    sync.Mutex
	conns map[net.Conn]struct{}
}

// StartProxy listens on 127.0.0.1 on a free port. limiter may be nil.
func StartProxy(gate *scope.Gate, limiter *ratelimit.PerHost, onDeny DenyFunc) (*Proxy, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	gated := gate.DialContext(&net.Dialer{Timeout: 10 * time.Second})
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if host, _, err := net.SplitHostPort(addr); err == nil {
			if err := limiter.Wait(ctx, host); err != nil {
				return nil, err
			}
		}
		return gated(ctx, network, addr)
	}
	p := &Proxy{
		gate: gate, onDeny: onDeny, ln: ln, dial: dial, conns: map[net.Conn]struct{}{},
		tr: &http.Transport{Proxy: nil, DialContext: dial, ResponseHeaderTimeout: 30 * time.Second},
	}
	p.srv = &http.Server{Handler: p, ReadHeaderTimeout: 10 * time.Second}
	go p.srv.Serve(ln) //nolint:errcheck // ends with Close
	return p, nil
}

// Addr is the proxy's host:port.
func (p *Proxy) Addr() string { return p.ln.Addr().String() }

// Close stops the proxy and every open tunnel.
func (p *Proxy) Close() error {
	err := p.srv.Close()
	p.mu.Lock()
	for c := range p.conns {
		c.Close()
	}
	p.mu.Unlock()
	p.tr.CloseIdleConnections()
	return err
}

func (p *Proxy) denied(w http.ResponseWriter, err error) bool {
	var d *scope.DeniedError
	if !scopeDenied(err, &d) {
		return false
	}
	if p.onDeny != nil {
		p.onDeny(d.Decision.Target, d.Decision.Reason)
	}
	w.Header().Set(blockedHeader, "1")
	http.Error(w, "blocked by ARTEX Lite scope gate: "+d.Decision.Reason, http.StatusForbidden)
	return true
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.tunnel(w, r)
		return
	}
	if !r.URL.IsAbs() {
		http.Error(w, "this is a proxy; send absolute-URI requests", http.StatusBadRequest)
		return
	}
	out := r.Clone(r.Context())
	out.RequestURI = ""
	out.Header.Del("Proxy-Connection")
	out.Header.Del("Proxy-Authorization")
	resp, err := p.tr.RoundTrip(out)
	if err != nil {
		if !p.denied(w, err) {
			http.Error(w, err.Error(), http.StatusBadGateway)
		}
		return
	}
	defer resp.Body.Close()
	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, resp.Body) //nolint:errcheck // client went away
}

func (p *Proxy) tunnel(w http.ResponseWriter, r *http.Request) {
	upstream, err := p.dial(r.Context(), "tcp", r.Host)
	if err != nil {
		if !p.denied(w, err) {
			http.Error(w, err.Error(), http.StatusBadGateway)
		}
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		upstream.Close()
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	client, buf, err := hj.Hijack()
	if err != nil {
		upstream.Close()
		return
	}
	p.track(client, upstream)
	if _, err := client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		p.untrack(client, upstream)
		return
	}
	done := make(chan struct{}, 2)
	go func() {
		if n := buf.Reader.Buffered(); n > 0 { // bytes the client sent early
			b, _ := buf.Reader.Peek(n)
			upstream.Write(b) //nolint:errcheck
		}
		io.Copy(upstream, client) //nolint:errcheck
		done <- struct{}{}
	}()
	go func() {
		io.Copy(client, upstream) //nolint:errcheck
		done <- struct{}{}
	}()
	<-done
	p.untrack(client, upstream)
}

func (p *Proxy) track(cs ...net.Conn) {
	p.mu.Lock()
	for _, c := range cs {
		p.conns[c] = struct{}{}
	}
	p.mu.Unlock()
}

func (p *Proxy) untrack(cs ...net.Conn) {
	p.mu.Lock()
	for _, c := range cs {
		c.Close()
		delete(p.conns, c)
	}
	p.mu.Unlock()
}

func scopeDenied(err error, d **scope.DeniedError) bool { return errors.As(err, d) }
