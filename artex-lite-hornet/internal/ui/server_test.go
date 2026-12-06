package ui

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/juhanimerilehto/artex-lite-hornet/internal/guard"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/recorder"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/store"
)

const xss = `<script>alert(1)</script><img src=x onerror=alert(2)>`

type fixture struct {
	srv    *Server
	url    string // with token
	base   string // without
	broker *Broker
	hub    *Hub
	xid    int64
	fid    int64
}

func setup(t *testing.T, withBroker bool) *fixture {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "ws.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	eng, err := st.CreateEngagement(ctx, "juice-lab", store.ModeLab, "Find one verified issue", []string{"127.0.0.1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	blobs := recorder.NewBlobs(filepath.Join(dir, "blobs"))
	goal, _ := eng.AddNode(ctx, store.NewNode{Kind: "goal", Payload: map[string]string{"text": "Find one verified issue"}})
	intent, _ := eng.AddNode(ctx, store.NewNode{Kind: "intent", Payload: map[string]string{"title": "Fingerprint " + xss}})
	eng.AddEdge(ctx, goal, intent, "spawns")
	eng.Annotate(ctx, intent, "result", "Express app found")
	fact, _ := eng.AddNode(ctx, store.NewNode{Kind: "fact", Payload: map[string]string{"text": "Runs on Express"}})
	eng.AddEdge(ctx, intent, fact, "yields")

	sha, _ := blobs.Put([]byte("<html>" + xss + " Welcome</html>"))
	xid, err := eng.RecordExchange(ctx, store.Exchange{NodeID: intent, Source: "http", Method: "GET", URL: "http://127.0.0.1:3000/",
		Host: "127.0.0.1", Status: 200, RespHeaders: map[string][]string{"X-Powered-By": {"Express"}}, RespBodySHA: sha, StartedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	eng.AddUsage(ctx, intent, "m", 12345, 678, 0)
	eng.AddUsage(ctx, 0, "m", 1000, 100, 0)
	fid, err := eng.AddFinding(ctx, store.Finding{NodeID: intent, Title: "Framework disclosed", Severity: "low", Status: "verified",
		Fingerprint: "fp", Description: "The X-Powered-By header names the framework.",
		Evidence: []store.Evidence{{ExchangeID: xid, Quote: "X-Powered-By: Express"}}})
	if err != nil {
		t.Fatal(err)
	}
	fnode, _ := eng.AddNode(ctx, store.NewNode{Kind: "finding", Payload: map[string]any{"finding_id": fid, "title": "Framework disclosed"}})
	eng.AddEdge(ctx, intent, fnode, "yields")
	eng.AppendToolCall(ctx, store.ToolCall{Tool: "http_request", Input: json.RawMessage(`{"url":"http://10.0.0.1/"}`),
		Decision: "deny", DecidedBy: "scope", Reason: "outside every included range", StartedAt: time.Now(), FinishedAt: time.Now()})

	f := &fixture{hub: NewHub(), xid: xid, fid: fid}
	opt := Options{Engagement: eng, Blobs: blobs, Hub: f.hub, Log: NewLogBuffer(100, f.hub)}
	if withBroker {
		f.broker = NewBroker(f.hub.Notify)
		opt.Broker = f.broker
	}
	srv, u, err := Start(0, opt)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	f.srv, f.url = srv, u
	f.base = strings.SplitN(u, "/?", 2)[0]
	return f
}

func client(t *testing.T) *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, Transport: &http.Transport{Proxy: nil}}
}

// login opens the token URL so the cookie is set.
func (f *fixture) login(t *testing.T) *http.Client {
	t.Helper()
	c := client(t)
	resp, err := c.Get(f.url)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 || resp.Request.URL.RawQuery != "" {
		t.Fatalf("login: %d at %s (token should be dropped from the URL)", resp.StatusCode, resp.Request.URL)
	}
	return c
}

func get(t *testing.T, c *http.Client, u string) (int, string, http.Header) {
	t.Helper()
	resp, err := c.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header
}

func TestAccessControl(t *testing.T) {
	f := setup(t, true)
	if code, _, _ := get(t, client(t), f.base+"/"); code != http.StatusUnauthorized {
		t.Fatalf("no token: %d, want 401", code)
	}
	if code, _, _ := get(t, client(t), f.base+"/?t=wrong"); code != http.StatusUnauthorized {
		t.Fatalf("wrong token: %d, want 401", code)
	}
	// DNS rebinding: a hostile name pointing at 127.0.0.1 sends its own Host.
	req, _ := http.NewRequest("GET", f.url, nil)
	req.Host = "attacker.example:" + strings.Split(f.base, ":")[2]
	resp, err := client(t).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("rebinding Host: %d, want 403", resp.StatusCode)
	}
	c := f.login(t)
	code, body, h := get(t, c, f.base+"/")
	if code != 200 || !strings.Contains(body, "juice-lab") || !strings.Contains(body, "Framework disclosed") {
		t.Fatalf("overview: %d\n%s", code, body)
	}
	if !strings.Contains(body, "1 calls · 12.3k in (0 cached) / 678 out") || !strings.Contains(body, "1 calls · 1.0k in (0 cached) / 100 out") {
		t.Fatalf("token use per intent and planner missing:\n%s", body)
	}
	csp := h.Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe-inline") || h.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("security headers: %v", h)
	}
}

func TestTargetContentIsEscaped(t *testing.T) {
	f := setup(t, false)
	c := f.login(t)
	for _, path := range []string{"/", "/graph", "/exchanges/1", "/findings/1"} {
		code, body, _ := get(t, c, f.base+path)
		if code != 200 {
			t.Fatalf("%s: %d", path, code)
		}
		if strings.Contains(body, "<script>alert") || strings.Contains(body, "<img src=x") {
			t.Fatalf("%s renders target content unescaped", path)
		}
	}
	_, body, _ := get(t, c, f.base+"/exchanges/1")
	if !strings.Contains(body, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Fatal("exchange body not shown escaped")
	}
	_, body, _ = get(t, c, f.base+"/findings/1")
	if !strings.Contains(body, "<mark>X-Powered-By: Express</mark>") {
		t.Fatalf("quote not highlighted:\n%s", body)
	}
	_, body, _ = get(t, c, f.base+"/graph")
	if !strings.Contains(body, "<svg") || !strings.Contains(body, `href="/findings/1"`) || !strings.Contains(body, "Runs on Express") {
		t.Fatalf("graph:\n%s", body)
	}
	_, body, _ = get(t, c, f.base+"/audit")
	if !strings.Contains(body, "intact") || !strings.Contains(body, "outside every included range") {
		t.Fatalf("audit:\n%s", body)
	}
}

func TestApprovalFromUI(t *testing.T) {
	f := setup(t, true)
	c := f.login(t)
	req := f.broker.Open(Request{Kind: KindApprove, NodeID: 3, Tool: "run_command", Summary: "run nmap -sV 127.0.0.1",
		Key: "run_command nmap", Class: "exec"})

	_, body, _ := get(t, c, f.base+"/")
	if !strings.Contains(body, "run nmap -sV 127.0.0.1") || !strings.Contains(body, "runs a program on this machine") {
		t.Fatalf("pending request not shown:\n%s", body)
	}
	csrf := f.srv.csrf
	post := func(form url.Values, origin string) int {
		r, _ := http.NewRequest("POST", f.base+"/requests/1", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		c2 := *c
		c2.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		resp, err := c2.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := post(url.Values{"answer": {"yes"}, "csrf": {csrf}}, "http://evil.example"); code != 403 {
		t.Fatalf("cross-origin POST: %d, want 403", code)
	}
	if code := post(url.Values{"answer": {"yes"}, "csrf": {csrf}}, ""); code != 403 {
		t.Fatalf("POST without Origin or Referer: %d, want 403", code)
	}
	if code := post(url.Values{"answer": {"yes"}, "csrf": {"nope"}}, f.base); code != 403 {
		t.Fatalf("POST with a bad CSRF field: %d, want 403", code)
	}
	select {
	case <-req.C():
		t.Fatal("a refused POST answered the request")
	default:
	}
	if code := post(url.Values{"answer": {"always"}, "csrf": {csrf}}, f.base); code != http.StatusSeeOther {
		t.Fatalf("valid POST: %d", code)
	}
	select {
	case a := <-req.C():
		if a != guard.Always {
			t.Fatalf("answer = %v, want Always", a)
		}
	case <-time.After(time.Second):
		t.Fatal("UI answer did not arrive")
	}
}

func TestReadOnlyRefusesAnswers(t *testing.T) {
	f := setup(t, false)
	c := f.login(t)
	r, _ := http.NewRequest("POST", f.base+"/requests/1", strings.NewReader("answer=yes&csrf="+f.srv.csrf))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", f.base)
	resp, err := c.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("read-only POST: %d, want 403", resp.StatusCode)
	}
}

func TestFinishMakesReadOnly(t *testing.T) {
	f := setup(t, true)
	c := f.login(t)
	f.broker.Open(Request{Kind: KindApprove, NodeID: 3, Tool: "http_request", Summary: "POST /x", Key: "k"})
	f.srv.Finish()
	_, body, _ := get(t, c, f.base+"/")
	if !strings.Contains(body, "read-only") || strings.Contains(body, "Waiting for you") {
		t.Fatalf("finished UI still offers answers:\n%s", body)
	}
	r, _ := http.NewRequest("POST", f.base+"/requests/1", strings.NewReader("answer=yes&csrf="+f.srv.csrf))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", f.base)
	resp, err := c.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("POST after Finish: %d, want 403", resp.StatusCode)
	}
}

func TestLiveUpdates(t *testing.T) {
	f := setup(t, true)
	c := f.login(t)
	resp, err := c.Get(f.base + "/events")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	rd := bufio.NewReader(resp.Body)
	rd.ReadString('\n') // ": connected"
	go func() {
		time.Sleep(50 * time.Millisecond)
		f.srv.opt.Log.Write([]byte("[worker #3] GET / -> 200\n"))
	}()
	deadline := time.After(3 * time.Second)
	for {
		lineCh := make(chan string, 1)
		go func() { l, _ := rd.ReadString('\n'); lineCh <- l }()
		select {
		case l := <-lineCh:
			if strings.HasPrefix(l, "event: update") {
				return
			}
		case <-deadline:
			t.Fatal("no update event after a log line")
		}
	}
}
