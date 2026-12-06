// Package browser drives the operator's installed Chrome or Edge over the
// DevTools protocol for authenticated testing.
//
//   - Chrome runs with its own profile inside the workspace, never the
//     operator's everyday profile.
//   - All traffic, loopback included, goes through Proxy, which dials through
//     the scope gate. QUIC and non-proxied WebRTC are off so nothing leaks around
//     the proxy.
//   - Documents, XHR/fetch calls and scripts are recorded as exchanges
//     (source "browser") from Chrome's network events, so findings can quote them.
//   - Chrome starts on the first browser action, not before.
package browser

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"

	"github.com/juhanimerilehto/artex-lite-hornet/internal/ratelimit"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/recorder"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/scope"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/store"
)

// blockedHeader marks the proxy's own 403 pages so they are never recorded
// as target evidence.
const blockedHeader = "X-Artex-Lite-Blocked"

// Options configure the browser.
type Options struct {
	ExecPath    string // Chrome or Edge binary
	ProfileDir  string // dedicated user-data-dir
	Headless    bool   // no window: operator handoff is unavailable
	InsecureTLS bool   // accept self-signed certificates (lab mode)
	Limiter     *ratelimit.PerHost
	Logf        func(format string, args ...any)
}

// Browser is one Chrome instance for one engagement run.
type Browser struct {
	eng   *store.Engagement
	gate  *scope.Gate
	blobs *recorder.Blobs
	opt   Options

	startOnce sync.Once
	startErr  error
	proxy     *Proxy
	allocStop context.CancelFunc
	tabStop   context.CancelFunc
	tab       context.Context

	node    atomic.Int64
	events  chan any
	pending sync.WaitGroup

	mu          sync.Mutex
	inflight    map[network.RequestID]*inflight
	deniedHosts map[string]bool // hosts the proxy refused, from any source
	recorded    []ExchangeRef
	blocked     []string
}

type inflight struct {
	method  string
	url     string
	reqHdr  http.Header
	reqBody []byte
	started time.Time
	status  int
	respHdr http.Header
	keep    bool
}

// ExchangeRef is a recorded exchange, as shown to the agent.
type ExchangeRef struct {
	ID     int64
	Method string
	URL    string
	Status int
}

// New returns a Browser; Chrome is not started yet.
func New(eng *store.Engagement, gate *scope.Gate, blobs *recorder.Blobs, opt Options) *Browser {
	if opt.Logf == nil {
		opt.Logf = func(string, ...any) {}
	}
	return &Browser{eng: eng, gate: gate, blobs: blobs, opt: opt,
		inflight: map[network.RequestID]*inflight{}, deniedHosts: map[string]bool{}}
}

// Headless reports whether the browser has no window.
func (b *Browser) Headless() bool { return b.opt.Headless }

// SetNode attributes the exchanges recorded from now on to intent node id.
func (b *Browser) SetNode(id int64) { b.node.Store(id) }

func (b *Browser) start() error {
	b.startOnce.Do(func() { b.startErr = b.launch() })
	return b.startErr
}

func (b *Browser) launch() error {
	if b.opt.ExecPath == "" {
		return errors.New("no Chrome or Edge found; install one, or run with -no-browser")
	}
	if err := os.MkdirAll(b.opt.ProfileDir, 0o700); err != nil {
		return err
	}
	// The proxy also sees Chrome's own background traffic, so its denials go to
	// the operator log only. The agent is told about blocks of its page's
	// requests, which handle() sees in the page's network events.
	p, err := StartProxy(b.gate, b.opt.Limiter, func(target, reason string) {
		host := target
		if h, _, err := net.SplitHostPort(target); err == nil {
			host = h
		}
		key := strings.ToLower(strings.Trim(host, "[]"))
		b.mu.Lock()
		seen := b.deniedHosts[key]
		b.deniedHosts[key] = true
		b.mu.Unlock()
		if !seen { // pages retry blocked hosts constantly; log each host once
			b.opt.Logf("[browser] BLOCKED %s: %s (further blocks of this host are not logged)", target, reason)
		}
	})
	if err != nil {
		return err
	}
	b.proxy = p
	opts := []chromedp.ExecAllocatorOption{
		chromedp.ExecPath(b.opt.ExecPath),
		chromedp.UserDataDir(b.opt.ProfileDir),
		chromedp.ProxyServer("http://" + p.Addr()),
		chromedp.Flag("proxy-bypass-list", "<-loopback>"), // loopback goes through the proxy too
		chromedp.Flag("disable-quic", true),
		chromedp.Flag("force-webrtc-ip-handling-policy", "disable_non_proxied_udp"),
		chromedp.Flag("webrtc-ip-handling-policy", "disable_non_proxied_udp"),
		chromedp.Flag("dns-prefetch-disable", true),
		chromedp.Flag("disable-background-networking", true),
		chromedp.Flag("disable-component-update", true),
		chromedp.Flag("disable-sync", true),
		chromedp.Flag("disable-default-apps", true),
		chromedp.Flag("no-pings", true),
		chromedp.Flag("metrics-recording-only", true),
		chromedp.Flag("disable-domain-reliability", true),
		chromedp.Flag("disable-client-side-phishing-detection", true),
		chromedp.Flag("disable-field-trial-config", true),
		chromedp.Flag("safebrowsing-disable-auto-update", true),
		chromedp.Flag("disable-breakpad", true),
		chromedp.Flag("disable-features", "Translate,OptimizationHints,MediaRouter,AutofillServerCommunication,CertificateTransparencyComponentUpdater"),
		chromedp.NoFirstRun,
		chromedp.NoDefaultBrowserCheck,
		chromedp.WindowSize(1280, 900),
	}
	if b.opt.Headless {
		opts = append(opts, chromedp.Headless)
	} else {
		opts = append(opts, chromedp.VisibleWindow)
	}
	if b.opt.InsecureTLS {
		opts = append(opts, chromedp.IgnoreCertErrors)
	}
	if runtime.GOOS == "linux" && os.Geteuid() == 0 {
		opts = append(opts, chromedp.NoSandbox) // Chrome refuses to run as root with the sandbox
	}
	allocCtx, allocStop := chromedp.NewExecAllocator(context.Background(), opts...)
	tab, tabStop := chromedp.NewContext(allocCtx)
	b.allocStop, b.tabStop, b.tab = allocStop, tabStop, tab

	b.events = make(chan any, 1024)
	if err := chromedp.Listen(tab, b.onEvent); err != nil {
		b.Close()
		return fmt.Errorf("start browser: %w", err)
	}
	go b.handleEvents()
	b.opt.Logf("[browser] started %s (profile %s)", b.opt.ExecPath, b.opt.ProfileDir)
	return nil
}

// onEvent runs on chromedp's reader goroutine: it must not block.
func (b *Browser) onEvent(ev any) {
	switch ev.(type) {
	case *network.EventRequestWillBeSent, *network.EventResponseReceived,
		*network.EventLoadingFinished, *network.EventLoadingFailed:
		b.pending.Add(1)
		select {
		case b.events <- ev:
		default:
			b.pending.Done() // queue full: drop rather than stall the browser
		}
	}
}

var keptTypes = map[network.ResourceType]bool{
	network.ResourceTypeDocument: true, network.ResourceTypeXHR: true,
	network.ResourceTypeFetch: true, network.ResourceTypeScript: true,
}

func (b *Browser) handleEvents() {
	for ev := range b.events {
		b.handle(ev)
		b.pending.Done()
	}
}

func (b *Browser) handle(ev any) {
	switch e := ev.(type) {
	case *network.EventRequestWillBeSent:
		b.mu.Lock()
		prev := b.inflight[e.RequestID]
		b.mu.Unlock()
		if prev != nil && e.RedirectResponse != nil {
			prev.status, prev.respHdr = int(e.RedirectResponse.Status), toHeader(e.RedirectResponse.Headers)
			b.record(prev, nil)
		}
		var body []byte
		for _, entry := range e.Request.PostDataEntries {
			body = append(body, entry.Bytes...)
		}
		b.mu.Lock()
		b.inflight[e.RequestID] = &inflight{
			method: e.Request.Method, url: e.Request.URL, reqHdr: toHeader(e.Request.Headers), reqBody: body,
			started: time.Now(), keep: keptTypes[e.Type],
		}
		b.mu.Unlock()
	case *network.EventResponseReceived:
		b.mu.Lock()
		if f := b.inflight[e.RequestID]; f != nil {
			f.status, f.respHdr = int(e.Response.Status), toHeader(e.Response.Headers)
			f.keep = f.keep || keptTypes[e.Type]
			if f.respHdr.Get(blockedHeader) != "" {
				b.blocked = append(b.blocked, f.url)
			}
		}
		b.mu.Unlock()
	case *network.EventLoadingFinished:
		b.mu.Lock()
		f := b.inflight[e.RequestID]
		delete(b.inflight, e.RequestID)
		b.mu.Unlock()
		if f == nil || !f.keep || f.status == 0 {
			return
		}
		ctx, cancel := context.WithTimeout(b.tab, 5*time.Second)
		res, err := chromedp.Call(ctx, network.GetResponseBody, network.GetResponseBodyParams{RequestID: e.RequestID})
		cancel()
		var body []byte
		if err == nil {
			body = res.Body
		}
		b.record(f, body)
	case *network.EventLoadingFailed:
		// A blocked request may surface as a failed tunnel (HTTPS) or, for
		// images and other no-cors loads, as ERR_BLOCKED_BY_ORB because Chrome
		// discards the proxy's 403. Match it to the hosts the proxy denied.
		b.mu.Lock()
		if f := b.inflight[e.RequestID]; f != nil {
			if u, err := url.Parse(f.url); err == nil && b.deniedHosts[strings.ToLower(u.Hostname())] {
				b.blocked = append(b.blocked, f.url)
			}
		}
		delete(b.inflight, e.RequestID)
		b.mu.Unlock()
	}
}

func (b *Browser) record(f *inflight, body []byte) {
	if f.respHdr.Get(blockedHeader) != "" {
		return // the proxy's own block page, not the target's response
	}
	if len(body) > recorder.MaxBody {
		body = body[:recorder.MaxBody]
	}
	reqSHA, err1 := b.blobs.Put(f.reqBody)
	respSHA, err2 := b.blobs.Put(body)
	if err := errors.Join(err1, err2); err != nil {
		b.opt.Logf("[browser] evidence write failed: %v", err)
		return
	}
	host := ""
	if u, err := url.Parse(f.url); err == nil {
		host = u.Hostname()
	}
	id, err := b.eng.RecordExchange(context.Background(), store.Exchange{
		NodeID: b.node.Load(), Source: "browser", Method: f.method, URL: f.url, Host: host, Status: f.status,
		ReqHeaders: f.reqHdr, RespHeaders: f.respHdr, ReqBodySHA: reqSHA, RespBodySHA: respSHA,
		StartedAt: f.started, Duration: time.Since(f.started),
	})
	if err != nil {
		b.opt.Logf("[browser] evidence write failed: %v", err)
		return
	}
	b.mu.Lock()
	b.recorded = append(b.recorded, ExchangeRef{ID: id, Method: f.method, URL: f.url, Status: f.status})
	b.mu.Unlock()
}

func toHeader(h network.Headers) http.Header {
	out := http.Header{}
	for k, v := range h {
		for _, line := range strings.Split(fmt.Sprint(v), "\n") {
			out.Add(k, line)
		}
	}
	return out
}

// Outcome is what one browser action produced.
type Outcome struct {
	URL       string
	Title     string
	Exchanges []ExchangeRef
	Blocked   []string
}

// do runs one action, waits for the page to settle and collects the exchanges
// and blocks it caused.
func (b *Browser) do(ctx context.Context, act chromedp.Action[chromedp.Void]) (*Outcome, error) {
	if err := b.start(); err != nil {
		return nil, err
	}
	b.mu.Lock()
	b.recorded, b.blocked = nil, nil
	b.mu.Unlock()

	actx, cancel := context.WithTimeout(b.tab, 30*time.Second)
	defer cancel()
	stop := context.AfterFunc(ctx, cancel)
	defer stop()
	_, err := chromedp.Run(actx, act)

	b.settle(ctx)
	out := &Outcome{}
	out.URL, _ = chromedp.Run(b.tab, chromedp.Location())
	out.Title, _ = chromedp.Run(b.tab, chromedp.Title())
	b.mu.Lock()
	out.Exchanges = append(out.Exchanges, b.recorded...)
	out.Blocked = append(out.Blocked, b.blocked...)
	b.mu.Unlock()
	return out, err
}

// settle waits briefly for late requests (XHR after load) and for evidence
// writes to finish.
func (b *Browser) settle(ctx context.Context) {
	select {
	case <-time.After(700 * time.Millisecond):
	case <-ctx.Done():
	}
	done := make(chan struct{})
	go func() { b.pending.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
	case <-ctx.Done():
	}
}

// Navigate opens rawURL. An out-of-scope host is refused before Chrome is asked.
func (b *Browser) Navigate(ctx context.Context, rawURL string) (*Outcome, error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("url must be an absolute http(s) URL, got %q", rawURL)
	}
	if d := b.gate.Check(ctx, u.Host); !d.Allowed {
		return nil, &scope.DeniedError{Decision: d}
	}
	return b.do(ctx, chromedp.Navigate(u.String()))
}

// Click clicks the first element matching a CSS selector.
func (b *Browser) Click(ctx context.Context, selector string) (*Outcome, error) {
	return b.do(ctx, chromedp.Click(chromedp.CSS(selector), chromedp.NodeVisible))
}

// Fill replaces the value of an input matching a CSS selector by typing it.
func (b *Browser) Fill(ctx context.Context, selector, value string) (*Outcome, error) {
	sel := chromedp.CSS(selector)
	return b.do(ctx, chromedp.Steps(
		chromedp.WaitVisible(sel),
		chromedp.Clear(sel),
		chromedp.SendKeys(sel, value),
	))
}

// pageJS returns the visible text plus links and forms, so the agent can act
// on the page without seeing it.
const pageJS = `(() => {
  const abs = (u) => { try { return new URL(u, location.href).href } catch (e) { return String(u) } };
  const links = [...document.querySelectorAll('a[href]')].slice(0, 60).map(a => ({text: (a.innerText || '').trim().slice(0, 80), href: abs(a.getAttribute('href'))}));
  const forms = [...document.querySelectorAll('form')].slice(0, 20).map(f => ({
    action: abs(f.getAttribute('action') || location.href), method: (f.getAttribute('method') || 'GET').toUpperCase(),
    fields: [...f.querySelectorAll('input,select,textarea,button')].slice(0, 40).map(i => ({tag: i.tagName.toLowerCase(), type: i.type || '', name: i.name || '', id: i.id || ''}))
  }));
  const inputs = [...document.querySelectorAll('input,textarea,button')].filter(i => !i.closest('form')).slice(0, 40)
    .map(i => ({tag: i.tagName.toLowerCase(), type: i.type || '', name: i.name || '', id: i.id || '', aria: i.getAttribute('aria-label') || ''}));
  return JSON.stringify({text: document.body ? document.body.innerText.slice(0, 12000) : '', links, forms, inputs});
})()`

// Page returns the current page's text, links and forms as JSON.
func (b *Browser) Page(ctx context.Context) (string, error) {
	if err := b.start(); err != nil {
		return "", err
	}
	actx, cancel := context.WithTimeout(b.tab, 15*time.Second)
	defer cancel()
	stop := context.AfterFunc(ctx, cancel)
	defer stop()
	return chromedp.Run(actx, chromedp.Evaluate[string](pageJS))
}

// Close stops Chrome and the proxy.
func (b *Browser) Close() {
	if b.tabStop != nil {
		b.tabStop()
	}
	if b.allocStop != nil {
		b.allocStop()
	}
	if b.proxy != nil {
		b.proxy.Close()
	}
}
