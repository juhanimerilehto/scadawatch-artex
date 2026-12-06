package engine

import (
	"context"
	"encoding/json"
	"io"
	"iter"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/norma/llm"

	"github.com/juhanimerilehto/artex-lite-hornet/internal/browser"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/doctor"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/guard"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/recorder"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/report"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/scope"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/store"
)

// turn is one scripted model reply: either a tool call or final text.
type turn struct {
	tool  string
	input any
	text  string
	stop  string // stop reason for a text turn; default end_turn
}

// scripted plays planner and worker turns in order, telling the roles apart by
// the system prompt.
type scripted struct {
	mu      sync.Mutex
	planner []turn
	worker  []turn
	t       *testing.T
	tasks   []string // first user message of each worker session
}

func (s *scripted) next(req llm.CompletionRequest) turn {
	s.mu.Lock()
	defer s.mu.Unlock()
	q := &s.worker
	if strings.HasPrefix(strings.Join(req.System, "\n"), "You are the planner") {
		q = &s.planner
	}
	if q == &s.worker && len(req.Messages) > 0 {
		for _, m := range req.Messages {
			for _, blk := range m.Content {
				txt := blk.Text
				if strings.Contains(txt, "## Your intent") && (len(s.tasks) == 0 || s.tasks[len(s.tasks)-1] != txt) {
					s.tasks = append(s.tasks, txt)
				}
			}
		}
	}
	if len(*q) == 0 {
		return turn{text: "nothing more to do"}
	}
	t := (*q)[0]
	*q = (*q)[1:]
	return t
}

func (s *scripted) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	t := s.next(req)
	return func(yield func(llm.StreamEvent, error) bool) {
		usage := llm.Usage{InputTokens: 100, OutputTokens: 10}
		if t.tool != "" {
			in, _ := json.Marshal(t.input)
			_ = yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: "call_" + t.tool, ToolName: t.tool}, nil) &&
				yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: string(in)}, nil) &&
				yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "tool_use", Usage: usage}, nil) &&
				yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
			return
		}
		stop := t.stop
		if stop == "" {
			stop = "end_turn"
		}
		if t.text != "" && !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: t.text}, nil) {
			return
		}
		_ = yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: stop, Usage: usage}, nil) &&
			yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (s *scripted) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for ev, err := range s.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(ev)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

// approver answers the plan review and denies every other ask.
type approver struct {
	plan  guard.Answer
	asked []string
}

func (a *approver) Approve(_ context.Context, _ int64, tool string, act guard.Action) guard.Answer {
	a.asked = append(a.asked, tool+": "+act.Summary)
	if tool == "plan" {
		return a.plan
	}
	return guard.No
}

type fixture struct {
	eng   *store.Engagement
	cfg   Config
	hits  map[string]int
	mu    sync.Mutex
	srv   *httptest.Server
	blobs *recorder.Blobs
}

func newFixture(t *testing.T, mode scope.Mode) *fixture {
	t.Helper()
	f := &fixture{hits: map[string]int{}}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.hits[r.Method+" "+r.URL.Path]++
		f.mu.Unlock()
		w.Header().Set("X-Powered-By", "Express")
		io.WriteString(w, "<html><title>Test Shop</title></html>")
	}))
	t.Cleanup(f.srv.Close)

	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "ws.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	include := []string{"127.0.0.0/8"}
	f.eng, err = st.CreateEngagement(ctx, "test", string(mode), "Find one verified issue", include, nil)
	if err != nil {
		t.Fatal(err)
	}
	gate, err := scope.New(scope.Spec{Mode: mode, Include: include}, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.blobs = recorder.NewBlobs(filepath.Join(dir, "blobs"))
	f.cfg = Config{
		Engagement: f.eng, Gate: gate, Recorder: recorder.New(f.eng, gate, f.blobs, recorder.Options{}),
		Blobs: f.blobs, Model: "scripted", Include: include, Log: io.Discard,
	}
	return f
}

func TestEndToEnd(t *testing.T) {
	f := newFixture(t, scope.ModeEngagement)
	ctx := context.Background()
	base := f.srv.URL
	prov := &scripted{t: t,
		planner: []turn{
			{tool: "add_intent", input: map[string]any{"title": "Fingerprint the web app", "detail": "GET / and note the stack", "priority": 5}},
			{text: "queued one intent"},
			{tool: "finish", input: map[string]any{"summary": "Stack identified; header disclosure verified."}},
			{text: "done"},
		},
		worker: []turn{
			{tool: "http_request", input: map[string]any{"method": "GET", "url": base + "/"}},
			{tool: "http_request", input: map[string]any{"method": "GET", "url": "http://10.1.2.3/"}},
			{tool: "http_request", input: map[string]any{"method": "POST", "url": base + "/api/reset", "body": "x"}},
			{tool: "report_finding", input: map[string]any{"title": "Framework disclosed", "severity": "low", "description": "d",
				"evidence": []any{map[string]any{"exchange_id": 1, "quote": "X-Powered-By: Rails"}}}},
			{tool: "report_finding", input: map[string]any{"title": "Framework disclosed", "severity": "low", "description": "d",
				"evidence": []any{map[string]any{"exchange_id": 1, "quote": "X-Powered-By: Express"}}}},
			{tool: "record_fact", input: map[string]any{"text": "The app runs on Express."}},
			{text: "Fingerprinted the app: Express, header disclosure reported."},
		},
	}
	appr := &approver{plan: guard.Yes}
	f.cfg.Provider, f.cfg.Approver = prov, appr

	out, err := Run(ctx, f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if out.Reason != "finished" || out.Intents != 1 {
		t.Fatalf("outcome = %+v", out)
	}

	// Only the in-scope GET reached the server: the POST was denied by the
	// operator and 10.1.2.3 by the scope gate.
	if f.hits["GET /"] != 1 || f.hits["POST /api/reset"] != 0 {
		t.Fatalf("server hits = %v", f.hits)
	}
	findings, _ := f.eng.Findings(ctx)
	if len(findings) != 1 || findings[0].Status != "verified" || findings[0].Evidence[0].Quote != "X-Powered-By: Express" {
		t.Fatalf("findings = %+v", findings)
	}

	calls, _ := f.eng.ToolCalls(ctx)
	var scopeDeny, humanDeny int
	for _, c := range calls {
		if c.Decision == "deny" && c.DecidedBy == "scope" {
			scopeDeny++
		}
		if c.Decision == "deny" && c.DecidedBy == "human" {
			humanDeny++
		}
	}
	if scopeDeny != 1 || humanDeny != 1 {
		t.Fatalf("audit: %d scope denials, %d operator denials; calls=%+v", scopeDeny, humanDeny, calls)
	}
	if err := f.eng.VerifyAuditChain(ctx); err != nil {
		t.Fatal(err)
	}
	if len(appr.asked) != 2 || !strings.HasPrefix(appr.asked[0], "plan:") || !strings.Contains(appr.asked[1], "POST") {
		t.Fatalf("approvals asked = %q", appr.asked)
	}
	intents, _ := f.eng.Nodes(ctx, "intent")
	if len(intents) != 1 || intents[0].State != "done" || !strings.Contains(payloadField(intents[0].Payload, "result"), "Express") {
		t.Fatalf("intent = %+v", intents)
	}
	if n, _ := f.eng.TotalTokens(ctx); n == 0 {
		t.Fatal("no token usage recorded")
	}
	// Usage is stored per model call: 7 scripted worker turns, 4 planner turns.
	if u, _ := f.eng.NodeUsage(ctx, intents[0].ID); u.Calls != 7 || u.InputTokens != 700 || u.OutputTokens != 70 {
		t.Fatalf("worker usage = %+v, want 7 calls of 100 in / 10 out", u)
	}
	if u, _ := f.eng.NodeUsage(ctx, 0); u.Calls != 4 {
		t.Fatalf("planner usage = %+v, want 4 calls", u)
	}
	if info, _ := f.eng.Info(ctx); info.State != "done" {
		t.Fatalf("engagement state = %s", info.State)
	}

	var md strings.Builder
	if err := report.Write(ctx, &md, f.eng, f.blobs); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"## Findings (1)", "Framework disclosed", "quote: `X-Powered-By: Express`",
		"audit chain intact", "## Blocked actions (2)", "| http_request | scope |"} {
		if !strings.Contains(md.String(), want) {
			t.Errorf("report lacks %q:\n%s", want, md.String())
		}
	}
}

func TestRejectedPlanSendsNothing(t *testing.T) {
	f := newFixture(t, scope.ModeLab)
	ctx := context.Background()
	f.cfg.Provider = &scripted{t: t,
		planner: []turn{
			{tool: "add_intent", input: map[string]any{"title": "Probe", "detail": "GET /"}},
			{text: "queued"},
		},
		worker: []turn{{tool: "http_request", input: map[string]any{"method": "GET", "url": f.srv.URL + "/"}}},
	}
	f.cfg.Approver = &approver{plan: guard.No}
	out, err := Run(ctx, f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if out.Reason != "plan_rejected" || len(f.hits) != 0 {
		t.Fatalf("outcome = %+v, hits = %v", out, f.hits)
	}
	if open, _ := f.eng.Nodes(ctx, "intent", "open"); len(open) != 0 {
		t.Fatalf("rejected intents still open: %+v", open)
	}
}

func TestBudgetStopsTheRun(t *testing.T) {
	f := newFixture(t, scope.ModeLab)
	f.cfg.TaskTokens = 50 // the first planner turn already spends 110
	f.cfg.Provider = &scripted{t: t, planner: []turn{
		{tool: "add_intent", input: map[string]any{"title": "Probe", "detail": "GET /"}},
		{text: "queued"},
	}}
	f.cfg.Approver = &approver{plan: guard.Yes}
	out, err := Run(context.Background(), f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if out.Reason != "budget" || len(f.hits) != 0 {
		t.Fatalf("outcome = %+v, hits = %v", out, f.hits)
	}
}

type fakeOperator struct{ asked []string }

func (o *fakeOperator) Handoff(_ context.Context, _ int64, msg string) bool {
	o.asked = append(o.asked, msg)
	return true
}

func TestEndToEndWithBrowser(t *testing.T) {
	if testing.Short() {
		t.Skip("starts Chrome")
	}
	exe := doctor.FindBrowser()
	if exe == "" {
		t.Skip("no Chrome or Edge installed")
	}
	f := newFixture(t, scope.ModeLab)
	ctx := context.Background()
	br := browser.New(f.eng, f.cfg.Gate, f.blobs, browser.Options{ExecPath: exe, ProfileDir: filepath.Join(t.TempDir(), "profile"), Headless: true})
	defer br.Close()
	op := &fakeOperator{}
	f.cfg.Browser, f.cfg.Operator = br, op
	f.cfg.Approver = &approver{plan: guard.Yes}
	f.cfg.Provider = &scripted{t: t,
		planner: []turn{
			{tool: "add_intent", input: map[string]any{"title": "Look at the shop in the browser", "detail": "open /"}},
			{text: "queued"},
			{tool: "finish", input: map[string]any{"summary": "done"}},
			{text: "done"},
		},
		worker: []turn{
			{tool: "browser_navigate", input: map[string]any{"url": f.srv.URL + "/"}},
			{tool: "browser_navigate", input: map[string]any{"url": "http://198.51.100.7/"}},
			{tool: "browser_handoff", input: map[string]any{"request": "sign in as the test user"}},
			{tool: "report_finding", input: map[string]any{"title": "Framework disclosed", "severity": "info", "description": "d",
				"evidence": []any{map[string]any{"exchange_id": 1, "quote": "X-Powered-By: Express"}}}},
			{text: "Checked the shop in the browser."},
		},
	}
	out, err := Run(ctx, f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if out.Reason != "finished" {
		t.Fatalf("outcome = %+v", out)
	}
	x, err := f.eng.Exchange(ctx, 1)
	if err != nil || x.Source != "browser" {
		t.Fatalf("exchange 1 = %+v %v, want the browser's document", x, err)
	}
	findings, _ := f.eng.Findings(ctx)
	if len(findings) != 1 || findings[0].Status != "verified" {
		t.Fatalf("findings = %+v", findings)
	}
	if len(op.asked) != 0 {
		t.Fatalf("a headless browser handed off to the operator: %v", op.asked)
	}
	calls, _ := f.eng.ToolCalls(ctx)
	scopeDenied := false
	for _, c := range calls {
		if c.Tool == "browser_navigate" && c.Decision == "deny" && c.DecidedBy == "scope" {
			scopeDenied = true
		}
	}
	if !scopeDenied {
		t.Fatal("out-of-scope browser navigation was not denied and audited")
	}
}

func TestDeclinedAndEmptyRepliesAreBlocked(t *testing.T) {
	f := newFixture(t, scope.ModeLab)
	ctx := context.Background()
	f.cfg.Approver = &approver{plan: guard.Yes}
	f.cfg.Provider = &scripted{t: t,
		planner: []turn{
			{tool: "add_intent", input: map[string]any{"title": "A", "detail": "x"}},
			{tool: "add_intent", input: map[string]any{"title": "B", "detail": "y"}},
			{text: "queued"},
			{stop: "refusal"}, // the planner declines the next round
		},
		worker: []turn{
			{stop: "refusal"}, // intent A: declined
			{text: ""},        // intent B: empty reply
		},
	}
	var log strings.Builder
	f.cfg.Log = &log
	out, err := Run(ctx, f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if out.Reason != "planner_declined" {
		t.Fatalf("outcome = %+v", out)
	}
	intents, _ := f.eng.Nodes(ctx, "intent")
	if len(intents) != 2 || intents[0].State != "blocked" || !strings.Contains(intents[0].BlockedReason, "declined") ||
		intents[1].State != "blocked" || !strings.Contains(intents[1].BlockedReason, "no result") {
		t.Fatalf("intents = %+v", intents)
	}
	var md strings.Builder
	report.Write(ctx, &md, f.eng, f.blobs)
	if !strings.Contains(md.String(), "(blocked: model declined (stop reason: refusal))") {
		t.Errorf("report does not show the declined intent:\n%s", md.String())
	}
	for _, want := range []string{"blocked: model declined (stop reason: refusal)", "model returned no result", "the model declined to plan further"} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("log lacks %q:\n%s", want, log.String())
		}
	}
}

func TestBudgetStopsInsideATask(t *testing.T) {
	f := newFixture(t, scope.ModeLab)
	ctx := context.Background()
	f.cfg.Approver = &approver{plan: guard.Yes}
	f.cfg.TaskTokens = 600 // each scripted turn costs 110
	var worker []turn
	for i := 0; i < 20; i++ {
		worker = append(worker, turn{tool: "http_request", input: map[string]any{"method": "GET", "url": f.srv.URL + "/"}})
	}
	f.cfg.Provider = &scripted{t: t,
		planner: []turn{{tool: "add_intent", input: map[string]any{"title": "Long task", "detail": "many requests"}}, {text: "queued"}},
		worker:  worker,
	}
	out, err := Run(ctx, f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if out.Reason != "budget" {
		t.Fatalf("outcome = %+v", out)
	}
	spent, _ := f.eng.TotalTokens(ctx)
	if spent > 600+110 {
		t.Fatalf("spent %d tokens on a 600 budget; the check must run before each model call", spent)
	}
	intents, _ := f.eng.Nodes(ctx, "intent")
	if intents[0].State != "paused" {
		t.Fatalf("intent state = %s, want paused so the next run continues it", intents[0].State)
	}
	if f.hits["GET /"] >= 20 {
		t.Fatal("the task ran to the end despite the budget")
	}

	// Raising the budget continues the paused intent.
	f.cfg.TaskTokens = 0
	f.cfg.Provider = &scripted{t: t, worker: []turn{{text: "finished the long task"}}}
	if _, err := Run(ctx, f.cfg); err != nil {
		t.Fatal(err)
	}
	intents, _ = f.eng.Nodes(ctx, "intent")
	if intents[0].State != "done" {
		t.Fatalf("after a second run the intent is %s, want done", intents[0].State)
	}
}

func TestOverlappingFindingNeedsDistinct(t *testing.T) {
	f := newFixture(t, scope.ModeLab)
	ctx := context.Background()
	f.cfg.Approver = &approver{plan: guard.Yes}
	ev := []any{map[string]any{"exchange_id": 1, "quote": "X-Powered-By: Express"}}
	f.cfg.Provider = &scripted{t: t,
		planner: []turn{{tool: "add_intent", input: map[string]any{"title": "A", "detail": "x"}}, {text: "queued"},
			{tool: "finish", input: map[string]any{"summary": "done"}}, {text: "ok"}},
		worker: []turn{
			{tool: "http_request", input: map[string]any{"method": "GET", "url": f.srv.URL + "/"}},
			{tool: "report_finding", input: map[string]any{"title": "Framework disclosed", "severity": "low", "description": "d", "evidence": ev}},
			{tool: "report_finding", input: map[string]any{"title": "Express version leak", "severity": "low", "description": "d", "evidence": ev}},
			{tool: "report_finding", input: map[string]any{"title": "Missing security headers", "severity": "low", "description": "d", "evidence": ev, "distinct": true}},
			{text: "done"},
		},
	}
	if _, err := Run(ctx, f.cfg); err != nil {
		t.Fatal(err)
	}
	fs, _ := f.eng.Findings(ctx)
	var titles []string
	for _, x := range fs {
		titles = append(titles, x.Title)
	}
	if len(fs) != 2 || strings.Contains(strings.Join(titles, "|"), "Express version leak") {
		t.Fatalf("findings = %q, want the first and the distinct one only", titles)
	}
	calls, _ := f.eng.ToolCalls(ctx)
	var refused bool
	for _, c := range calls {
		if c.Tool == "report_finding" && strings.Contains(string(c.Input), "Express version leak") {
			refused = true
		}
	}
	if !refused {
		t.Fatal("the overlapping report was not attempted")
	}
}

func TestIntentCapEndsOnlyThatIntent(t *testing.T) {
	f := newFixture(t, scope.ModeLab)
	ctx := context.Background()
	f.cfg.Approver = &approver{plan: guard.Yes}
	f.cfg.IntentTokens = 400 // each scripted turn costs 110
	var worker []turn
	for i := 0; i < 20; i++ {
		worker = append(worker, turn{tool: "http_request", input: map[string]any{"method": "GET", "url": f.srv.URL + "/"}})
	}
	f.cfg.Provider = &scripted{t: t,
		planner: []turn{{tool: "add_intent", input: map[string]any{"title": "Greedy task", "detail": "many requests"}}, {text: "queued"},
			{tool: "finish", input: map[string]any{"summary": "done"}}},
		worker: worker,
	}
	out, err := Run(ctx, f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if out.Reason == "budget" {
		t.Fatalf("the intent cap stopped the whole run: %+v", out)
	}
	intents, _ := f.eng.Nodes(ctx, "intent")
	if intents[0].State != "exhausted" || !strings.Contains(intents[0].BlockedReason, "intent token cap") {
		t.Fatalf("intent = %s %q, want exhausted by the cap", intents[0].State, intents[0].BlockedReason)
	}
	if f.hits["GET /"] > 5 {
		t.Fatalf("%d requests after a 400-token cap", f.hits["GET /"])
	}
}

func TestWorkersSeeWhatWasAlreadyFetched(t *testing.T) {
	f := newFixture(t, scope.ModeLab)
	ctx := context.Background()
	f.cfg.Approver = &approver{plan: guard.Yes}
	prov := &scripted{t: t,
		planner: []turn{
			{tool: "add_intent", input: map[string]any{"title": "Fetch the home page", "priority": 9}},
			{tool: "add_intent", input: map[string]any{"title": "Look at the home page again", "priority": 1}},
			{text: "queued"},
		},
		worker: []turn{
			{tool: "http_request", input: map[string]any{"method": "GET", "url": f.srv.URL + "/"}},
			{tool: "http_request", input: map[string]any{"method": "GET", "url": f.srv.URL + "/"}},
			{text: "fetched it"},
			{text: "found it in the store"},
		},
	}
	f.cfg.Provider = prov
	if _, err := Run(ctx, f.cfg); err != nil {
		t.Fatal(err)
	}
	if len(prov.tasks) < 2 {
		t.Fatalf("worker tasks = %d: %q", len(prov.tasks), prov.tasks)
	}
	if strings.Contains(prov.tasks[0], "Already fetched") {
		t.Fatalf("first worker had nothing fetched yet:\n%s", prov.tasks[0])
	}
	second := prov.tasks[1]
	want := "- exchange 2: GET " + f.srv.URL + "/ -> 200"
	if !strings.Contains(second, "## Already fetched") || !strings.Contains(second, want) || strings.Count(second, "GET "+f.srv.URL+"/ ") != 1 {
		t.Fatalf("second worker's task should list the latest fetch once (%q):\n%s", want, second)
	}
}
