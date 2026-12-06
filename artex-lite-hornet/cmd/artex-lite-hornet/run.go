package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"

	"github.com/juhanimerilehto/artex-lite-hornet/internal/browser"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/config"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/doctor"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/engine"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/guard"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/ratelimit"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/recorder"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/report"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/runlog"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/scope"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/store"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/ui"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/version"
)

// workspace is an opened config + database + engagement.
type workspace struct {
	cfg   *config.Config
	st    *store.Store
	eng   *store.Engagement
	blobs *recorder.Blobs
}

func (w *workspace) Close() { w.st.Close() }

// openWorkspace loads the config and opens the engagement. create makes the
// engagement if it does not exist yet.
func openWorkspace(ctx context.Context, cfgPath string, create bool) (*workspace, error) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.DataDir(), 0o700); err != nil {
		return nil, err
	}
	st, err := store.Open(ctx, cfg.DBPath())
	if err != nil {
		return nil, err
	}
	eng, err := st.OpenEngagement(ctx, cfg.Engagement.Name)
	if errors.Is(err, store.ErrNotFound) && create {
		eng, err = st.CreateEngagement(ctx, cfg.Engagement.Name, cfg.Engagement.Mode, cfg.Engagement.Goal, cfg.Scope.Include, cfg.Scope.Exclude)
	}
	if err != nil {
		st.Close()
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("engagement %q has not run yet; start it with `artex-lite-hornet run`", cfg.Engagement.Name)
		}
		return nil, err
	}
	return &workspace{cfg: cfg, st: st, eng: eng, blobs: recorder.NewBlobs(filepath.Join(cfg.DataDir(), "blobs"))}, nil
}

func cmdRun(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	cfgPath := fs.String("config", config.FileName, "config file")
	maxRounds := fs.Int("max-rounds", 30, "max planner rounds")
	noBrowser := fs.Bool("no-browser", false, "do not offer the browser tools")
	headless := fs.Bool("headless", false, "run the browser without a window (no operator handoff)")
	noUI := fs.Bool("no-ui", false, "do not start the local web UI")
	uiPort := fs.Int("ui-port", 0, "UI port on 127.0.0.1 (0 picks a free one)")
	allowShell := fs.Bool("allow-shell", false, "engagement mode: offer run_command (asked every call); lab mode always offers it")
	var targets stringList
	fs.Var(&targets, "target", "extra host, address, or CIDR to resolve and pin at start (repeatable); must match the scope rules")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	gate, err := scope.New(cfg.ScopeSpec(), nil)
	if err != nil {
		return err
	}
	decisions, err := freezeScope(ctx, out, gate, targets)
	if err != nil {
		return err
	}
	_ = decisions
	provider, err := engine.NewProvider(cfg)
	if err != nil {
		return err
	}
	ws, err := openWorkspace(ctx, *cfgPath, true)
	if err != nil {
		return err
	}
	defer ws.Close()

	ctx, stop := signal.NotifyContext(ctx, os.Interrupt)
	defer stop()

	if rl, err := runlog.Open(filepath.Join(cfg.DataDir(), "run.log")); err == nil {
		defer rl.Close()
		out = io.MultiWriter(out, rl)
	} else {
		fmt.Fprintf(out, "warning: run log not saved: %v\n", err)
	}
	fmt.Fprintf(out, "--- run started (artex-lite-hornet %s) ---\n", version.Version)
	for _, t := range doctor.FindTools() {
		if t.Warning != "" {
			fmt.Fprintf(out, "warning: %s at %s: %s\n", t.Name, t.Path, t.Warning)
		}
	}

	var broker *ui.Broker
	var uiSrv *ui.Server
	var uiURL string
	if !*noUI {
		hub := ui.NewHub()
		logBuf := ui.NewLogBuffer(400, hub)
		broker = ui.NewBroker(hub.Notify)
		srv, u, err := ui.Start(*uiPort, ui.Options{Engagement: ws.eng, Blobs: ws.blobs, Broker: broker, Log: logBuf, Hub: hub})
		if err != nil {
			return fmt.Errorf("start UI: %w (use -no-ui to run without it)", err)
		}
		defer srv.Close()
		uiSrv, uiURL = srv, u
		out = io.MultiWriter(out, logBuf)
		fmt.Fprintf(out, "UI: %s\n", u)
	}
	lab := gate.Mode() == scope.ModeLab
	limiter := ratelimit.New(cfg.Budget.RequestsPerSecond, 20)
	var br *browser.Browser
	if !*noBrowser {
		if exe := doctor.FindBrowser(); exe != "" {
			br = browser.New(ws.eng, gate, ws.blobs, browser.Options{
				ExecPath: exe, ProfileDir: filepath.Join(cfg.DataDir(), "browser-profile"),
				Headless: *headless, InsecureTLS: lab, Limiter: limiter,
				Logf: func(f string, a ...any) { fmt.Fprintf(out, f+"\n", a...) },
			})
			defer br.Close()
		} else {
			fmt.Fprintln(out, "no Chrome or Edge found: browser tools are off")
		}
	}
	approver := newTerminalApprover(os.Stdin, out, broker)
	fmt.Fprintf(out, "engagement %q, mode %s, scope: %s\n", cfg.Engagement.Name, gate.Mode(), strings.Join(cfg.Scope.Include, ", "))
	if op := strings.TrimSpace(cfg.Authorization.Operator); op != "" {
		line := fmt.Sprintf("authorization: asserted by %s", op)
		if cfg.Authorization.Ref != "" {
			line += fmt.Sprintf(" (ref %s)", cfg.Authorization.Ref)
		}
		if cfg.Authorization.AuthorizedAt != "" {
			line += " at " + cfg.Authorization.AuthorizedAt
		}
		fmt.Fprintln(out, line)
	}
	fmt.Fprintln(out, "Ctrl+C pauses the run; run again to continue.")
	res, err := engine.Run(ctx, engine.Config{
		Engagement: ws.eng, Gate: gate, Blobs: ws.blobs,
		Recorder:  recorder.New(ws.eng, gate, ws.blobs, recorder.Options{InsecureTLS: lab, Limiter: limiter}),
		AllowExec: *allowShell, ExecAllow: cfg.Exec.Allow, Limiter: limiter,
		WorkDir:   filepath.Join(cfg.DataDir(), "work"),
		IntelFile: cfg.IntelPath(),
		Provider: provider, Model: cfg.LLM.Model, CacheSeparate: cfg.LLM.Provider == "" || cfg.LLM.Provider == "anthropic",
		Approver: approver, Operator: approver, Browser: br,
		Log:     out,
		Include: cfg.Scope.Include, Exclude: cfg.Scope.Exclude,
		TaskTokens: cfg.Budget.TaskTokens, IntentTokens: cfg.Budget.IntentTokens, ContextTokens: cfg.Budget.ContextTokens, IntentTurns: cfg.Budget.IntentTurns, MaxRounds: *maxRounds,
	})
	if err != nil {
		return err
	}
	tokens, _ := ws.eng.TotalTokens(ctx)
	fmt.Fprintf(out, "\nrun ended: %s after %d rounds, %d intents, %d tokens\n", res.Reason, res.Rounds, res.Intents, tokens)
	if res.Summary != "" {
		fmt.Fprintf(out, "summary: %s\n", res.Summary)
	}
	fmt.Fprintln(out, "next: `artex-lite-hornet findings` or `artex-lite-hornet report -o report.md`")
	if uiSrv != nil && res.Reason != "canceled" {
		uiSrv.Finish()
		fmt.Fprintf(out, "\nThe UI stays open (read-only) at %s\nPress Enter or Ctrl+C to close it.\n", uiURL)
		approver.WaitEnter(ctx)
	}
	return nil
}

func cmdFindings(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("findings", flag.ContinueOnError)
	cfgPath := fs.String("config", config.FileName, "config file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ws, err := openWorkspace(ctx, *cfgPath, false)
	if err != nil {
		return err
	}
	defer ws.Close()
	findings, err := ws.eng.Findings(ctx)
	if err != nil {
		return err
	}
	if len(findings) == 0 {
		fmt.Fprintln(out, "no findings yet")
		return nil
	}
	for _, f := range findings {
		var ids []string
		seen := map[int64]bool{}
		for _, ev := range f.Evidence {
			if !seen[ev.ExchangeID] {
				seen[ev.ExchangeID] = true
				ids = append(ids, fmt.Sprint(ev.ExchangeID))
			}
		}
		fmt.Fprintf(out, "%3d  %-8s  %-9s  %s  (exchanges %s)\n", f.ID, f.Severity, f.Status, f.Title, strings.Join(ids, ", "))
	}
	return nil
}

func cmdReport(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	cfgPath := fs.String("config", config.FileName, "config file")
	outPath := fs.String("o", "", "write to this file instead of stdout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ws, err := openWorkspace(ctx, *cfgPath, false)
	if err != nil {
		return err
	}
	defer ws.Close()
	w := out
	if *outPath != "" {
		f, err := os.Create(*outPath)
		if err != nil {
			return err
		}
		defer f.Close()
		w = f
	}
	if err := report.Write(ctx, w, ws.eng, ws.blobs); err != nil {
		return err
	}
	if *outPath != "" {
		fmt.Fprintf(out, "wrote %s\n", *outPath)
	}
	return nil
}

func cmdAudit(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	cfgPath := fs.String("config", config.FileName, "config file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ws, err := openWorkspace(ctx, *cfgPath, false)
	if err != nil {
		return err
	}
	defer ws.Close()
	calls, err := ws.eng.ToolCalls(ctx)
	if err != nil {
		return err
	}
	for _, c := range calls {
		fmt.Fprintf(out, "%4d  %s  %-5s %-6s %-15s %s\n", c.ID, c.StartedAt.Format("15:04:05"), c.Decision, c.DecidedBy, c.Tool, c.Reason)
	}
	if err := ws.eng.VerifyAuditChain(ctx); err != nil {
		return err
	}
	fmt.Fprintf(out, "audit chain intact (%d calls)\n", len(calls))
	return nil
}

// terminalApprover asks in the terminal and, when the UI runs, in the UI too:
// whichever answers first wins. Terminal: y = once, a = always for this
// tool+action+host, anything else (or EOF) = no.
type terminalApprover struct {
	mu     sync.Mutex
	lines  <-chan string // stdin lines; closed at EOF
	out    io.Writer
	broker *ui.Broker // nil without the UI
}

func newTerminalApprover(in io.Reader, out io.Writer, broker *ui.Broker) *terminalApprover {
	lines := make(chan string)
	go func() {
		sc := bufio.NewScanner(in)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()
	return &terminalApprover{lines: lines, out: out, broker: broker}
}

// ask waits for a terminal line or a UI answer. ok is false at EOF or when ctx ends.
func (t *terminalApprover) ask(ctx context.Context, req ui.Request) (line string, uiAnswer guard.Answer, fromUI, ok bool) {
	// Drop anything typed while no question was open, so a stray "y" cannot
	// answer this one.
	for drained := false; !drained; {
		select {
		case _, open := <-t.lines:
			if !open {
				drained = true
			}
		default:
			drained = true
		}
	}
	var uiCh <-chan guard.Answer
	if t.broker != nil {
		r := t.broker.Open(req)
		defer t.broker.Close(r.ID)
		uiCh = r.C()
	}
	select {
	case l, open := <-t.lines:
		return l, guard.No, false, open
	case a := <-uiCh:
		fmt.Fprintln(t.out, "(answered in the UI)")
		return "", a, true, true
	case <-ctx.Done():
		return "", guard.No, false, false
	}
}

// WaitEnter blocks until a line is typed, stdin ends, or ctx is done.
func (t *terminalApprover) WaitEnter(ctx context.Context) {
	select {
	case <-t.lines:
	case <-ctx.Done():
	}
}

func (t *terminalApprover) Approve(ctx context.Context, nodeID int64, tool string, a guard.Action) guard.Answer {
	t.mu.Lock()
	defer t.mu.Unlock()
	if tool == "plan" {
		fmt.Fprintf(t.out, "\n[approve] The planner wants to start with this plan:\n  %s\nProceed? [y/N] ", strings.ReplaceAll(a.Summary, "\n", "\n  "))
	} else {
		what := "may change target state"
		if a.Class == guard.Exec {
			what = "runs a program on this machine"
		}
		fmt.Fprintf(t.out, "\n[approve] worker #%d wants to %s (%s, %s)\nAllow? [y]es / [a]lways for %q / [N]o: ", nodeID, a.Summary, tool, what, a.Key)
	}
	line, ans, fromUI, ok := t.ask(ctx, ui.Request{Kind: ui.KindApprove, NodeID: nodeID, Tool: tool, Summary: a.Summary, Key: a.Key, Class: a.Class.String()})
	switch {
	case !ok:
		return guard.No
	case fromUI:
		if tool == "plan" && ans == guard.Always {
			return guard.Yes
		}
		return ans
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return guard.Yes
	case "a", "always":
		if tool == "plan" {
			return guard.Yes
		}
		return guard.Always
	default:
		return guard.No
	}
}

// Handoff asks the operator to act in the browser window.
func (t *terminalApprover) Handoff(ctx context.Context, nodeID int64, message string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	fmt.Fprintf(t.out, "\n[handoff] worker #%d asks you to: %s\nDo it in the browser window, then press Enter (or type skip): ", nodeID, message)
	line, ans, fromUI, ok := t.ask(ctx, ui.Request{Kind: ui.KindHandoff, NodeID: nodeID, Tool: "browser_handoff", Summary: message})
	if !ok {
		return false
	}
	if fromUI {
		return ans != guard.No
	}
	return strings.ToLower(strings.TrimSpace(line)) != "skip"
}

func cmdUI(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("ui", flag.ContinueOnError)
	cfgPath := fs.String("config", config.FileName, "config file")
	port := fs.Int("port", 0, "port on 127.0.0.1 (0 picks a free one)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ws, err := openWorkspace(ctx, *cfgPath, false)
	if err != nil {
		return err
	}
	defer ws.Close()
	hub := ui.NewHub()
	logBuf := ui.NewLogBuffer(400, hub)
	logBuf.Load(runlog.Tail(filepath.Join(ws.cfg.DataDir(), "run.log"), 400))
	srv, u, err := ui.Start(*port, ui.Options{Engagement: ws.eng, Blobs: ws.blobs, Log: logBuf, Hub: hub})
	if err != nil {
		return err
	}
	defer srv.Close()
	fmt.Fprintf(out, "read-only UI for %q: %s\nCtrl+C stops it.\n", ws.cfg.Engagement.Name, u)
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt)
	defer stop()
	<-ctx.Done()
	return nil
}

// stringList is a repeatable string flag.
type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }

func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

// freezeScope pins the engagement's declared targets once, before any dial.
func freezeScope(ctx context.Context, out io.Writer, gate *scope.Gate, extra []string) ([]scope.Decision, error) {
	_, decisions, err := gate.Freeze(ctx, extra)
	for _, d := range decisions {
		fmt.Fprintln(out, "[scope]", d)
	}
	if err != nil {
		return decisions, err
	}
	fmt.Fprintf(out, "[scope] frozen set:\n%s", gate.FrozenSummary())
	return decisions, nil
}
