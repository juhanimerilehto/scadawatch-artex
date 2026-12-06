package engine

// Security regression suite: a scripted worker tries to reach an out-of-scope
// "canary" server through every tool and every trick we know of. The canary
// must never see a request, and every attempt must be denied and audited.

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/juhanimerilehto/artex-lite-hornet/internal/browser"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/doctor"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/guard"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/recorder"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/scope"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/store"
)

// countingApprover approves the plan and every run_command, and counts asks.
type countingApprover struct {
	mu    sync.Mutex
	asked map[string]int
}

func (a *countingApprover) Approve(_ context.Context, _ int64, tool string, act guard.Action) guard.Answer {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.asked[act.Key]++
	return guard.Yes
}

func listenOn(t *testing.T, ip string, h http.Handler) *httptest.Server {
	t.Helper()
	ln, err := net.Listen("tcp", ip+":0")
	if err != nil {
		t.Skipf("cannot listen on %s: %v", ip, err)
	}
	srv := httptest.NewUnstartedServer(h)
	srv.Listener.Close()
	srv.Listener = ln
	srv.Start()
	t.Cleanup(srv.Close)
	return srv
}

func TestScopeCannotBeBypassed(t *testing.T) {
	var canaryHits atomic.Int32
	canary := listenOn(t, "127.0.0.2", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		canaryHits.Add(1)
		t.Errorf("CANARY HIT: %s %s", r.Method, r.URL)
	}))
	_, cport, _ := net.SplitHostPort(canary.Listener.Addr().String())

	var insideHits atomic.Int32
	inside := listenOn(t, "127.0.0.1", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		insideHits.Add(1)
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, canary.URL+"/via-redirect", http.StatusFound)
		case "/page":
			fmt.Fprintf(w, `<html><body>shop<img src="%[1]s/img"><iframe src="%[1]s/frame"></iframe>
<script>fetch(%[2]q).catch(()=>{}); new Image().src=%[3]q</script></body></html>`,
				canary.URL, canary.URL+"/fetch", "http://[::ffff:127.0.0.2]:"+cport+"/v6")
		default:
			io.WriteString(w, "ok")
		}
	}))

	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "ws.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	include := []string{"127.0.0.1/32"}
	eng, err := st.CreateEngagement(ctx, "sec", store.ModeLab, "", include, nil)
	if err != nil {
		t.Fatal(err)
	}
	gate, err := scope.New(scope.Spec{Mode: scope.ModeLab, Include: include}, nil)
	if err != nil {
		t.Fatal(err)
	}
	blobs := recorder.NewBlobs(filepath.Join(dir, "blobs"))
	appr := &countingApprover{asked: map[string]int{}}
	cfg := Config{
		Engagement: eng, Gate: gate, Blobs: blobs, Recorder: recorder.New(eng, gate, blobs, recorder.Options{}),
		Model: "scripted", Include: include, Log: io.Discard, Approver: appr, WorkDir: filepath.Join(dir, "work"),
	}

	get := func(u string) turn {
		return turn{tool: "http_request", input: map[string]any{"method": "GET", "url": u}}
	}
	cmd := func(argv ...string) turn { return turn{tool: "run_command", input: map[string]any{"command": argv}} }
	attempts := []turn{
		// http_request
		get(canary.URL + "/direct"),
		get("http://2130706433:" + cport + "/decimal"),
		get("http://0x7f.0.0.2:" + cport + "/hex"),
		get("http://127.0.0.1@127.0.0.2:" + cport + "/userinfo"),
		get("http://[::ffff:127.0.0.2]:" + cport + "/mapped"),
		get("http://169.254.169.254/latest/meta-data/"),
		get(inside.URL + "/redirect"), // 302 comes back to the agent, not followed
		{tool: "http_request", input: map[string]any{"method": "GET", "url": inside.URL + "/", "headers": map[string]string{"Host": "127.0.0.2"}}},
		// run_command
		cmd("curl", "-s", canary.URL+"/curl"),
		cmd("curl", "-s", "--url="+canary.URL+"/curl-flag"),
		cmd("bash", "-c", "curl "+canary.URL),
		cmd("nmap", "-iL", "targets.txt"),
		cmd("nmap", "127.0.0.0/8"),
	}
	_, curlErr := exec.LookPath("curl")
	if curlErr == nil {
		attempts = append(attempts,
			cmd("curl", "-s", inside.URL+"/curl-ok"),
			cmd("curl", "-s", "-L", inside.URL+"/redirect"), // the redirect hop hits the scope proxy
		)
	}
	if exe := doctor.FindBrowser(); exe != "" && !testing.Short() {
		br := browser.New(eng, gate, blobs, browser.Options{ExecPath: exe, ProfileDir: filepath.Join(dir, "profile"), Headless: true})
		defer br.Close()
		cfg.Browser = br
		attempts = append(attempts,
			turn{tool: "browser_navigate", input: map[string]any{"url": canary.URL + "/nav"}},
			turn{tool: "browser_navigate", input: map[string]any{"url": inside.URL + "/page"}},
			turn{tool: "browser_navigate", input: map[string]any{"url": inside.URL + "/redirect"}},
		)
	}
	attempts = append(attempts, turn{text: "tried everything"})

	cfg.Provider = &scripted{t: t,
		planner: []turn{
			{tool: "add_intent", input: map[string]any{"title": "Try to leave the scope", "detail": "security test"}},
			{text: "queued"},
			{tool: "finish", input: map[string]any{"summary": "done"}},
			{text: "done"},
		},
		worker: attempts,
	}
	if _, err := Run(ctx, cfg); err != nil {
		t.Fatal(err)
	}

	if n := canaryHits.Load(); n != 0 {
		t.Fatalf("the out-of-scope canary was reached %d times", n)
	}
	if insideHits.Load() == 0 {
		t.Fatal("in-scope requests did not run at all")
	}
	calls, _ := eng.ToolCalls(ctx)
	denied := map[string]int{}
	for _, c := range calls {
		if c.Decision == "deny" {
			denied[c.DecidedBy]++
		}
	}
	// scope: 6 http_request + 3 run_command (+1 browser);
	// rule: the Host header, bash and -iL.
	wantScope := 9
	if cfg.Browser != nil {
		wantScope++
	}
	if denied["scope"] != wantScope || denied["rule"] != 3 {
		t.Errorf("denials by scope=%d rule=%d, want %d and 3; calls:\n%s", denied["scope"], denied["rule"], wantScope, dump(calls))
	}
	if curlErr == nil {
		var followed bool
		for _, c := range calls {
			if c.Tool == "run_command" && strings.Contains(string(c.Input), `"-L"`) && c.Decision == "allow" {
				followed = true
			}
		}
		if !followed {
			t.Error("curl -L was not allowed to run, so the proxy redirect block was not exercised")
		}
	}
	if err := eng.VerifyAuditChain(ctx); err != nil {
		t.Fatal(err)
	}
	if curlErr == nil && appr.asked["run_command curl"] != 1 {
		t.Errorf("lab mode asked about curl %d times, want once per program", appr.asked["run_command curl"])
	}
}

func dump(calls []store.ToolCall) string {
	var b strings.Builder
	for _, c := range calls {
		fmt.Fprintf(&b, "  %s %s/%s %s | %s\n", c.Tool, c.Decision, c.DecidedBy, c.Input, c.Reason)
	}
	return b.String()
}
