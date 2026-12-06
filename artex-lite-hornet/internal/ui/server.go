// Package ui is ARTEX Lite's local web UI: overview, approvals, the
// exploration graph, findings with their evidence, exchanges and the audit log.
//
// It is server-rendered (html/template, no Node build) and locked down:
//   - listens on 127.0.0.1 only;
//   - every request needs the per-run token (given once in the URL, then kept
//     in an HttpOnly, SameSite=Strict cookie);
//   - the Host header must be the loopback address it listens on, so a DNS
//     rebinding page cannot reach it;
//   - POSTs need a same-origin Origin header and a CSRF field;
//   - a strict Content-Security-Policy (no inline script) and html/template
//     escaping, because everything shown from targets is untrusted.
package ui

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/juhanimerilehto/artex-lite-hornet/internal/evidence"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/guard"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/recorder"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/store"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/version"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

const cookieName = "artex_lite_token"

// maxShown bounds how much of a body an exchange page renders.
const maxShown = 128 << 10

// Options configure a Server.
type Options struct {
	Engagement *store.Engagement
	Blobs      *recorder.Blobs
	Broker     *Broker    // nil: read-only, no approvals
	Log        *LogBuffer // nil: no run log
	Hub        *Hub       // nil: no live updates
	Token      string     // "" generates one
}

// Server is the running UI.
type Server struct {
	opt      Options
	tmpl     *template.Template
	csrf     string
	ln       net.Listener
	srv      *http.Server
	hosts    map[string]bool
	stopCh   chan struct{}
	finished atomic.Bool
}

// Finish switches the UI to read-only once the run has ended: nothing is
// waiting for an answer any more, but the results stay browsable.
func (s *Server) Finish() {
	s.finished.Store(true)
	s.opt.Hub.Notify()
}

func (s *Server) readOnly() bool { return s.opt.Broker == nil || s.finished.Load() }

// NewToken returns a random URL-safe token.
func NewToken() string {
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}

// Start listens on 127.0.0.1:port (0 picks a free port) and returns the URL
// to open, token included.
func Start(port int, opt Options) (*Server, string, error) {
	if opt.Token == "" {
		opt.Token = NewToken()
	}
	if opt.Hub == nil {
		opt.Hub = NewHub()
	}
	tmpl, err := template.New("").Funcs(funcs).ParseFS(templateFS, "templates/*.html")
	if err != nil {
		return nil, "", err
	}
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return nil, "", err
	}
	p := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	sum := sha256.Sum256([]byte("csrf:" + opt.Token))
	s := &Server{
		opt: opt, tmpl: tmpl, csrf: hex.EncodeToString(sum[:16]), ln: ln, stopCh: make(chan struct{}),
		hosts: map[string]bool{"127.0.0.1:" + p: true, "localhost:" + p: true},
	}
	s.srv = &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go s.srv.Serve(ln) //nolint:errcheck // ends with Close
	return s, "http://127.0.0.1:" + p + "/?t=" + opt.Token, nil
}

// Close stops the server and ends live-update streams.
func (s *Server) Close() error {
	close(s.stopCh)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return s.srv.Shutdown(ctx)
}

// Handler is the UI with every security check applied.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.overview)
	mux.HandleFunc("GET /graph", s.graph)
	mux.HandleFunc("GET /findings/{id}", s.finding)
	mux.HandleFunc("GET /exchanges/{id}", s.exchange)
	mux.HandleFunc("GET /audit", s.audit)
	mux.HandleFunc("GET /events", s.events)
	mux.HandleFunc("POST /requests/{id}", s.answer)
	static, _ := fs.Sub(staticFS, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	return s.secure(mux)
}

func (s *Server) secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "+
			"connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")

		// Anti DNS-rebinding: a hostile page's requests carry its own host name.
		if len(s.hosts) > 0 && !s.hosts[strings.ToLower(r.Host)] {
			http.Error(w, "unexpected Host header", http.StatusForbidden)
			return
		}
		if t := r.URL.Query().Get("t"); t != "" && r.Method == http.MethodGet {
			if !s.tokenOK(t) {
				http.Error(w, "wrong token", http.StatusUnauthorized)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: cookieName, Value: t, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
			clean := *r.URL
			q := clean.Query()
			q.Del("t")
			clean.RawQuery = q.Encode()
			http.Redirect(w, r, clean.RequestURI(), http.StatusSeeOther)
			return
		}
		c, err := r.Cookie(cookieName)
		if err != nil || !s.tokenOK(c.Value) {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, "Open the URL that artex-lite-hornet printed in the terminal (it carries the access token).")
			return
		}
		if r.Method == http.MethodPost {
			if !s.sameOrigin(r) || subtle.ConstantTimeCompare([]byte(r.FormValue("csrf")), []byte(s.csrf)) != 1 {
				http.Error(w, "cross-site request refused", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) tokenOK(t string) bool {
	return subtle.ConstantTimeCompare([]byte(t), []byte(s.opt.Token)) == 1
}

func (s *Server) sameOrigin(r *http.Request) bool {
	want := "http://" + r.Host
	if o := r.Header.Get("Origin"); o != "" {
		return o == want
	}
	ref, err := url.Parse(r.Header.Get("Referer"))
	return err == nil && ref.Scheme+"://"+ref.Host == want
}

// ---- pages -----------------------------------------------------------------

type page struct {
	Title    string
	Nav      string
	CSRF     string
	Version  string
	ReadOnly bool
	Data     any
}

func (s *Server) render(w http.ResponseWriter, name, nav, title string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	err := s.tmpl.ExecuteTemplate(w, name, page{Title: title, Nav: nav, CSRF: s.csrf, Version: version.Version,
		ReadOnly: s.readOnly(), Data: data})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

type intentRow struct {
	ID     int64
	Title  string
	State  string
	Reason string
	Result string
	Usage  store.Usage
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request) {
	ctx, eng := r.Context(), s.opt.Engagement
	info, err := eng.Info(ctx)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	intents, _ := eng.Nodes(ctx, "intent")
	usage := map[int64]store.Usage{}
	if all, err := eng.UsageByNode(ctx); err == nil {
		for _, u := range all {
			usage[u.NodeID] = u
		}
	}
	var rows []intentRow
	for _, n := range intents {
		if n.State == "deleted" {
			continue
		}
		rows = append(rows, intentRow{ID: n.ID, Title: payloadString(n.Payload, "title"), State: n.State,
			Reason: n.BlockedReason, Result: payloadString(n.Payload, "result"), Usage: usage[n.ID]})
	}
	findings, _ := eng.Findings(ctx)
	tokens, _ := eng.TotalTokens(ctx)
	calls, _ := eng.ToolCalls(ctx)
	recent := calls
	if len(recent) > 12 {
		recent = recent[len(recent)-12:]
	}
	reverse(recent)
	var pending []Request
	if !s.readOnly() {
		pending = s.opt.Broker.Pending()
	}
	var logLines []string
	if s.opt.Log != nil {
		logLines = s.opt.Log.Tail(40)
	}
	s.render(w, "overview.html", "overview", info.Name, map[string]any{
		"Info": info, "Intents": rows, "Findings": findings, "Tokens": tokens, "Planner": usage[0], "Calls": len(calls),
		"Recent": recent, "Pending": pending, "Log": logLines, "Live": s.opt.Log != nil,
	})
}

func (s *Server) graph(w http.ResponseWriter, r *http.Request) {
	ctx, eng := r.Context(), s.opt.Engagement
	nodes, err := eng.AllNodes(ctx)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	edges, _ := eng.Edges(ctx)
	s.render(w, "graph.html", "graph", "Graph", buildGraph(nodes, edges))
}

type evidenceView struct {
	Exchange *store.Exchange
	Quotes   []string
	Excerpt  string
}

func (s *Server) finding(w http.ResponseWriter, r *http.Request) {
	ctx, eng := r.Context(), s.opt.Engagement
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	findings, err := eng.Findings(ctx)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	for _, f := range findings {
		if f.ID != id {
			continue
		}
		var ev []evidenceView
		for _, g := range evidence.GroupByExchange(f.Evidence) {
			x, err := eng.Exchange(ctx, g.ExchangeID)
			if err != nil {
				continue
			}
			body, _ := s.opt.Blobs.Get(x.RespBodySHA)
			ev = append(ev, evidenceView{Exchange: x, Quotes: g.Quotes, Excerpt: evidence.Excerpt(recorder.ResponseText(x, body), g.Quotes, 2400)})
		}
		s.render(w, "finding.html", "findings", f.Title, map[string]any{"Finding": f, "Evidence": ev})
		return
	}
	http.NotFound(w, r)
}

func (s *Server) exchange(w http.ResponseWriter, r *http.Request) {
	ctx, eng := r.Context(), s.opt.Engagement
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	x, err := eng.Exchange(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	reqBody, _ := s.opt.Blobs.Get(x.ReqBodySHA)
	respBody, _ := s.opt.Blobs.Get(x.RespBodySHA)
	s.render(w, "exchange.html", "", fmt.Sprintf("Exchange %d", x.ID), map[string]any{
		"X": x, "ReqBody": showBody(reqBody), "Response": showBody([]byte(recorder.ResponseText(x, respBody))),
	})
}

func (s *Server) audit(w http.ResponseWriter, r *http.Request) {
	ctx, eng := r.Context(), s.opt.Engagement
	calls, err := eng.ToolCalls(ctx)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	chain := "intact"
	if err := eng.VerifyAuditChain(ctx); err != nil {
		chain = err.Error()
	}
	reverse(calls)
	s.render(w, "audit.html", "audit", "Audit log", map[string]any{"Calls": calls, "Chain": chain})
}

func (s *Server) answer(w http.ResponseWriter, r *http.Request) {
	if s.readOnly() {
		http.Error(w, "read-only", http.StatusForbidden)
		return
	}
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	var a guard.Answer
	switch r.FormValue("answer") {
	case "yes", "done":
		a = guard.Yes
	case "always":
		a = guard.Always
	default:
		a = guard.No
	}
	s.opt.Broker.Answer(id, a)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// events streams "update" whenever the run changes, for live pages.
func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", 500)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	ch := s.opt.Hub.subscribe()
	defer s.opt.Hub.unsubscribe(ch)
	fmt.Fprint(w, ": connected\n\n")
	fl.Flush()
	tick := time.NewTicker(25 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.stopCh:
			return
		case <-ch:
			fmt.Fprint(w, "event: update\ndata: 1\n\n")
		case <-tick.C:
			fmt.Fprint(w, ": keepalive\n\n")
		}
		fl.Flush()
	}
}

// ---- helpers ---------------------------------------------------------------

type shownBody struct {
	Text   string
	Binary int
	More   int
}

func showBody(b []byte) shownBody {
	switch {
	case len(b) == 0:
		return shownBody{}
	case !utf8.Valid(b):
		return shownBody{Binary: len(b)}
	case len(b) > maxShown:
		return shownBody{Text: string(b[:maxShown]), More: len(b) - maxShown}
	}
	return shownBody{Text: string(b)}
}

func reverse[T any](s []T) {
	for i, j := 0, len(s)-1; i < j; i, j = i+1, j-1 {
		s[i], s[j] = s[j], s[i]
	}
}

var funcs = template.FuncMap{
	"since": func(t time.Time) string { return t.Format("15:04:05") },
	"date":  func(t time.Time) string { return t.Format("2006-01-02 15:04") },
	"sevClass": func(s string) string {
		switch s {
		case "critical", "high", "medium", "low", "info":
			return "sev-" + s
		}
		return "sev-info"
	},
	"split": func(s string) []string { return strings.Split(s, "\n") },
	"trim":  strings.TrimSpace,
	"mark":  evidence.Mark, // escapes everything, then marks each quote
	"k": func(n int) string { // 950, 12.3k, 1.20M
		switch {
		case n >= 1_000_000:
			return fmt.Sprintf("%.2fM", float64(n)/1e6)
		case n >= 1000:
			return fmt.Sprintf("%.1fk", float64(n)/1e3)
		}
		return fmt.Sprint(n)
	},
}
