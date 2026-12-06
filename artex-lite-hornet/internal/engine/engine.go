// Package engine runs ARTEX Lite's agent loop on the Norma runtime:
//
//	planner round -> operator reviews the first plan -> one worker per intent
//	-> facts, assets and verified findings written back -> next planner round
//
// One worker runs at a time. Every tool goes through the guard (approval policy
// + audit) and every request through the recorder (scope gate + evidence).
package engine

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/compaction"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"

	"github.com/juhanimerilehto/artex-lite-hornet/internal/browser"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/cmdpolicy"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/guard"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/ratelimit"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/recorder"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/scope"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/store"
)

//go:embed prompts/planner.md
var plannerPrompt string

//go:embed prompts/worker.md
var workerPrompt string

// Config is what one run needs.
type Config struct {
	Engagement *store.Engagement
	Gate       *scope.Gate
	Recorder   *recorder.Recorder
	Blobs      *recorder.Blobs
	Provider   llm.Provider
	Model      string
	Approver   guard.Approver
	Log        io.Writer
	Browser    *browser.Browser // nil: no browser tools
	Operator   Operator         // nil: browser handoff unavailable

	// AllowExec offers run_command in engagement mode (lab mode always has it).
	AllowExec bool
	ExecAllow []string           // programs added to the built-in allow list
	WorkDir   string             // working directory for commands
	Limiter   *ratelimit.PerHost // per-host pacing for the command proxy
	IntelFile string             // scadawatch targets.json (read-only tool); "" disables it

	Include, Exclude []string // shown to the agents
	TaskTokens       int      // stop when this many tokens are spent (0: no limit)
	IntentTokens     int      // cap per worker session; the intent ends as exhausted (0: no cap)
	CacheSeparate    bool     // provider reports cache reads outside input tokens (Anthropic)
	ContextTokens    int      // context size at which old tool outputs are cleared (default 32000)
	IntentTurns      int      // max model turns per worker
	PlannerTurns     int      // max model turns per planner round (default 8)
	MaxRounds        int      // max planner rounds (default 30)
	IntentsPerRound  int      // max intents run between planner rounds (default 3)
}

// Outcome says why a run ended.
type Outcome struct {
	Reason  string // finished, nothing_left, budget, plan_rejected, max_rounds, canceled
	Summary string
	Rounds  int
	Intents int
}

type run struct {
	Config
	eng    *store.Engagement
	rec    *recorder.Recorder
	blobs  *recorder.Blobs
	guard  *guard.Guard
	policy *cmdpolicy.Policy

	execProxyOnce sync.Once
	execProxyP    *browser.Proxy
	execProxyErr  error
}

func (r *run) logf(format string, args ...any) {
	if r.Log != nil {
		fmt.Fprintf(r.Log, format+"\n", args...)
	}
}

// Run drives the engagement until the planner finishes, nothing is left to do,
// the budget is spent, the operator rejects the plan, or ctx is canceled.
func Run(ctx context.Context, cfg Config) (Outcome, error) {
	if cfg.PlannerTurns == 0 {
		cfg.PlannerTurns = 8
	}
	if cfg.MaxRounds == 0 {
		cfg.MaxRounds = 30
	}
	if cfg.IntentsPerRound == 0 {
		cfg.IntentsPerRound = 3
	}
	if cfg.IntentTurns == 0 {
		cfg.IntentTurns = 40
	}
	if cfg.WorkDir == "" {
		cfg.WorkDir = os.TempDir()
	}
	r := &run{Config: cfg, eng: cfg.Engagement, rec: cfg.Recorder, blobs: cfg.Blobs,
		guard:  guard.New(cfg.Engagement, cfg.Gate.Mode(), cfg.Approver),
		policy: cmdpolicy.New(cfg.Gate, cfg.ExecAllow)}
	if cfg.Gate != nil && !cfg.Gate.IsFrozen() {
		_, decisions, ferr := cfg.Gate.Freeze(ctx, nil)
		if ferr != nil {
			return Outcome{}, ferr
		}
		for _, d := range decisions {
			r.logf("[scope] %s", d)
		}
	}
	defer func() {
		if r.execProxyP != nil {
			r.execProxyP.Close()
		}
	}()
	out, err := r.loop(ctx)
	state := "paused"
	if out.Reason == "finished" || out.Reason == "nothing_left" {
		state = "done"
	}
	_ = r.eng.SetState(context.WithoutCancel(ctx), state)
	return out, err
}

func (r *run) loop(ctx context.Context) (Outcome, error) {
	var out Outcome
	goalID, err := r.ensureGoal(ctx)
	if err != nil {
		return out, err
	}
	if err := r.eng.SetState(ctx, "running"); err != nil {
		return out, err
	}
	reviewed, err := r.anyIntentEverClaimed(ctx)
	if err != nil {
		return out, err
	}
	if n, err := r.eng.ReopenPaused(ctx); err != nil {
		return out, err
	} else if n > 0 {
		r.logf("[engine] continuing %d paused intent(s)", n)
	}
	idle := 0
	for out.Rounds < r.MaxRounds {
		if err := ctx.Err(); err != nil {
			out.Reason = "canceled"
			return out, nil
		}
		if r.overBudget(ctx) {
			return r.budgetOut(ctx, out), nil
		}
		if _, err := r.eng.ReclaimExpired(ctx, store.IntentClaimTTL); err != nil {
			return out, err
		}

		out.Rounds++
		added, summary, stop, err := r.plannerRound(ctx, goalID)
		if errors.Is(err, ErrBudget) {
			return r.budgetOut(ctx, out), nil
		}
		if err != nil {
			return out, err
		}
		if len(added) == 0 && summary == "" {
			if stop == "refusal" {
				r.logf("[planner] the model declined to plan further (stop reason: refusal)")
				out.Reason = "planner_declined"
				return out, nil
			}
			r.logf("[planner] no new intents (stop reason: %s)", stopName(stop))
		}
		if summary != "" {
			out.Reason, out.Summary = "finished", summary
			_ = r.eng.Annotate(ctx, goalID, "summary", summary)
			r.logf("[planner] finished: %s", oneLine(summary))
			return out, nil
		}
		if !reviewed && len(added) > 0 {
			if !r.reviewPlan(ctx, added) {
				out.Reason = "plan_rejected"
				return out, nil
			}
			reviewed = true
		}

		ran := 0
		for ran < r.IntentsPerRound && !r.overBudget(ctx) {
			id, token, err := r.eng.ClaimNextIntent(ctx, "worker-1")
			if err != nil {
				return out, err
			}
			if id == 0 {
				break
			}
			err = r.workIntent(ctx, id, token)
			if errors.Is(err, ErrBudget) {
				out.Intents++
				return r.budgetOut(ctx, out), nil
			}
			if err != nil {
				return out, err
			}
			ran++
			out.Intents++
		}
		if len(added) == 0 && ran == 0 {
			idle++
			if idle >= 2 {
				out.Reason = "nothing_left"
				return out, nil
			}
		} else {
			idle = 0
		}
	}
	out.Reason = "max_rounds"
	return out, nil
}

func (r *run) ensureGoal(ctx context.Context) (int64, error) {
	goals, err := r.eng.Nodes(ctx, "goal")
	if err != nil {
		return 0, err
	}
	if len(goals) > 0 {
		return goals[0].ID, nil
	}
	info, err := r.eng.Info(ctx)
	if err != nil {
		return 0, err
	}
	begin, err := r.eng.AddNode(ctx, store.NewNode{Kind: "begin", Origin: "engine"})
	if err != nil {
		return 0, err
	}
	goal := info.Goal
	if strings.TrimSpace(goal) == "" {
		goal = "Find and verify security issues in the in-scope targets."
	}
	id, err := r.eng.AddNode(ctx, store.NewNode{Kind: "goal", Origin: "operator", Payload: map[string]string{"text": goal}})
	if err != nil {
		return 0, err
	}
	return id, r.eng.AddEdge(ctx, begin, id, "spawns")
}

func (r *run) anyIntentEverClaimed(ctx context.Context) (bool, error) {
	intents, err := r.eng.Nodes(ctx, "intent", "running", "paused", "done", "blocked", "exhausted", "stopped")
	return len(intents) > 0, err
}

func (r *run) overBudget(ctx context.Context) bool {
	if r.TaskTokens <= 0 {
		return false
	}
	n, err := r.eng.TotalTokens(ctx)
	return err == nil && n >= r.TaskTokens
}

// budgetOut ends the run on the token budget, logging it once.
func (r *run) budgetOut(ctx context.Context, out Outcome) Outcome {
	n, _ := r.eng.TotalTokens(context.WithoutCancel(ctx))
	r.logf("[engine] token budget reached (%d of %d); raise budget.task_tokens to continue", n, r.TaskTokens)
	out.Reason = "budget"
	return out
}

func stopName(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

// reviewPlan asks the operator to approve the first plan. A rejection drops
// the proposed intents.
func (r *run) reviewPlan(ctx context.Context, ids []int64) bool {
	var lines []string
	for _, id := range ids {
		if n, err := r.eng.Node(ctx, id); err == nil {
			lines = append(lines, fmt.Sprintf("#%d %s", id, payloadField(n.Payload, "title")))
		}
	}
	a := guard.Action{Class: guard.Write, Key: "plan", Summary: strings.Join(lines, "\n")}
	if r.Approver == nil || r.Approver.Approve(ctx, 0, "plan", a) == guard.No {
		for _, id := range ids {
			_ = r.eng.DropIntent(ctx, id)
		}
		r.logf("[engine] plan rejected; nothing was sent to the target")
		return false
	}
	return true
}

func (r *run) plannerRound(ctx context.Context, goalID int64) (added []int64, summary, stop string, err error) {
	state, err := r.stateSummary(ctx)
	if err != nil {
		return nil, "", "", err
	}
	tools := []tool.CoreTool{r.addIntentTool(goalID, &added), r.finishTool(&summary)}
	_, stop, err = r.session(ctx, 0, plannerPrompt, tools, r.PlannerTurns,
		state+"\n\nDecide the next step: add up to 3 intents, or call finish.", 0)
	return added, summary, stop, err
}

func (r *run) workIntent(ctx context.Context, id int64, token string) error {
	n, err := r.eng.Node(ctx, id)
	if err != nil {
		return err
	}
	r.logf("[worker #%d] start: %s", id, payloadField(n.Payload, "title"))

	hbCtx, stopHB := context.WithCancel(ctx)
	defer stopHB()
	go func() {
		t := time.NewTicker(store.IntentClaimHeartbeatInterval)
		defer t.Stop()
		for {
			select {
			case <-hbCtx.Done():
				return
			case <-t.C:
				_ = r.eng.Heartbeat(hbCtx, id, token)
			}
		}
	}()

	tools := []tool.CoreTool{r.httpTool(id), r.searchExchangeTool(id), r.readExchangeTool(id), r.decodeTool(id),
		r.recordAssetTool(id), r.recordFactTool(id), r.reportFindingTool(id)}
	if r.Browser != nil {
		tools = append(tools, r.browserTools(id)...)
	}
	if r.Gate.Mode() == scope.ModeLab || r.AllowExec {
		tools = append(tools, r.execTool(ctx, id))
	}
	if strings.TrimSpace(r.IntelFile) != "" {
		tools = append(tools, r.scadawatchEvidenceTool(id))
	}
	scopeText := fmt.Sprintf("## Scope\nMode: %s\nInclude: %s\nExclude: %s\n\n## Frozen set\nOnly hosts and addresses pinned at start can be contacted. Do not plan or request anything else.\n%s",
		r.Gate.Mode(), list(r.Include), list(r.Exclude), r.Gate.FrozenSummary())
	task := fmt.Sprintf("## Your intent (#%d)\n%s\n\n%s", id, payloadField(n.Payload, "title"), payloadField(n.Payload, "detail"))
	if known := r.knownFindings(ctx); known != "" {
		task += "\n\n## Already reported (do not report these again)\n" + known
	}
	if fetched := r.knownRequests(ctx); fetched != "" {
		task += "\n\n## Already fetched (search or read these with search_exchange / read_exchange instead of requesting them again)\n" + fetched
	}
	term, stop, err := r.session(ctx, id, workerPrompt+"\n\n"+scopeText, tools, r.IntentTurns, task, r.IntentTokens)
	stopHB()
	if errors.Is(err, ErrIntentBudget) {
		reason := fmt.Sprintf("intent token cap reached (%d)", r.IntentTokens)
		r.logf("[worker #%d] exhausted: %s%s", id, reason, r.usageNote(ctx, id))
		return r.eng.Settle(ctx, id, token, "exhausted", reason)
	}
	if errors.Is(err, ErrBudget) {
		r.logf("[worker #%d] paused: token budget reached%s", id, r.usageNote(context.WithoutCancel(ctx), id))
		return errors.Join(r.eng.Settle(context.WithoutCancel(ctx), id, token, "paused", "token budget reached"), ErrBudget)
	}
	if err != nil && ctx.Err() != nil {
		// Canceled: leave the intent for the next run.
		return errors.Join(r.eng.Settle(context.WithoutCancel(ctx), id, token, "paused", "run canceled"), ctx.Err())
	}
	if err != nil && transient(err) {
		// The provider kept dropping the connection even after retries: keep
		// the intent for the next run instead of marking it as a dead end.
		r.logf("[worker #%d] paused: model connection failed after retries: %v%s", id, err, r.usageNote(ctx, id))
		return r.eng.Settle(ctx, id, token, "paused", "model connection failed; resumes on the next run")
	}
	if err != nil {
		r.logf("[worker #%d] error: %v", id, err)
		return r.eng.Settle(ctx, id, token, "blocked", err.Error())
	}
	result := strings.TrimSpace(term.Text)
	_ = r.eng.Annotate(ctx, id, "result", result)
	state, reason := "done", ""
	switch {
	case stop == "refusal":
		state, reason = "blocked", "model declined (stop reason: refusal)"
	case term.Reason == harness.ReasonMaxTurns:
		state, reason = "exhausted", "turn limit reached"
	case term.Reason != harness.ReasonCompleted:
		state, reason = "blocked", string(term.Reason)
	case result == "":
		state, reason = "blocked", "model returned no result (stop reason: "+stopName(stop)+")"
	}
	if reason != "" {
		r.logf("[worker #%d] %s: %s%s", id, state, reason, r.usageNote(ctx, id))
	} else {
		r.logf("[worker #%d] %s%s: %s", id, state, r.usageNote(ctx, id), oneLine(result))
	}
	return r.eng.Settle(ctx, id, token, state, reason)
}

// session runs one Norma session to its end and records token usage.
// It returns the stop reason of the last model reply.
func (r *run) session(ctx context.Context, nodeID int64, system string, tools []tool.CoreTool, maxTurns int, input string, tokenCap int) (*harness.Terminal, string, error) {
	spent, _ := r.eng.TotalTokens(ctx)
	m := &meter{inner: r.Provider, base: spent, limit: r.TaskTokens, cap: tokenCap, cacheSeparate: r.CacheSeparate,
		onCall: func(u llm.Usage) {
			_ = r.eng.AddUsage(context.WithoutCancel(ctx), nodeID, r.Model, u.InputTokens, u.OutputTokens, u.CacheReadTokens)
		},
		onRetry: func(attempt int, err error) {
			who := "planner"
			if nodeID != 0 {
				who = fmt.Sprintf("worker #%d", nodeID)
			}
			r.logf("[%s] model connection failed, retrying (%d/%d) in %s: %v", who, attempt, len(retryDelays), retryDelays[attempt-1], err)
		}}
	window := r.ContextTokens
	if window <= 0 {
		window = 32000
	}
	sess := agentcore.NewSession(agentcore.Options{
		Provider: m,
		// Old tool outputs are cleared once the context passes ~60% of this
		// window (the latest five stay), and the history is summarized near
		// it, so each turn re-sends a bounded context, not the whole run.
		Compaction:              &compaction.Config{ContextWindow: window, MaxOutputTokens: 8000},
		SystemPrompt:            []string{system},
		Tools:                   tools,
		PermissionMode:          permission.ModeBypass, // the guard decides inside each tool
		MaxTurns:                maxTurns,
		UntrustedOutputBoundary: true,
	})
	defer sess.Close()
	var term *harness.Terminal
	for ev, err := range sess.Prompt(ctx, input) {
		if err != nil {
			return nil, m.LastStop(), err
		}
		if ev.Kind == harness.KindResult {
			term = ev.Terminal
		}
	}
	if term == nil {
		return nil, m.LastStop(), errors.New("session ended without a result")
	}
	if term.Err != nil && term.Reason != harness.ReasonCompleted && term.Reason != harness.ReasonMaxTurns {
		return term, m.LastStop(), fmt.Errorf("%s: %w", term.Reason, term.Err)
	}
	return term, m.LastStop(), nil
}

// knownFindings lists the findings so far, so a worker does not report them again.
func (r *run) knownFindings(ctx context.Context) string {
	fs, err := r.eng.Findings(ctx)
	if err != nil || len(fs) == 0 {
		return ""
	}
	var b strings.Builder
	for _, f := range fs {
		fmt.Fprintf(&b, "- finding %d [%s] %s\n", f.ID, f.Severity, f.Title)
	}
	return b.String()
}

// stateSummary is the planner's view of the engagement.
func (r *run) stateSummary(ctx context.Context) (string, error) {
	var b strings.Builder
	info, err := r.eng.Info(ctx)
	if err != nil {
		return "", err
	}
	goals, _ := r.eng.Nodes(ctx, "goal")
	goal := info.Goal
	if len(goals) > 0 {
		goal = payloadField(goals[0].Payload, "text")
	}
	fmt.Fprintf(&b, "## Engagement %q\nGoal: %s\n\n## Scope\nMode: %s\nInclude: %s\nExclude: %s\n",
		info.Name, goal, r.Gate.Mode(), list(r.Include), list(r.Exclude))
	if summary := r.Gate.FrozenSummary(); summary != "" {
		b.WriteString("\n## Frozen set (pinned at start; only these targets can be contacted)\n")
		b.WriteString(summary)
	}

	intents, err := r.eng.Nodes(ctx, "intent")
	if err != nil {
		return "", err
	}
	b.WriteString("\n## Intents\n")
	if len(intents) == 0 {
		b.WriteString("(none yet)\n")
	}
	for _, n := range intents {
		if n.State == "deleted" {
			continue
		}
		state := n.State
		if n.BlockedReason != "" {
			state += ": " + n.BlockedReason
		}
		fmt.Fprintf(&b, "- #%d [%s] %s", n.ID, state, payloadField(n.Payload, "title"))
		if res := payloadField(n.Payload, "result"); res != "" {
			fmt.Fprintf(&b, " -> %s", oneLine(res))
		}
		b.WriteString("\n")
	}

	facts, _ := r.eng.Nodes(ctx, "fact", "confirmed")
	b.WriteString("\n## Facts\n")
	if len(facts) == 0 {
		b.WriteString("(none yet)\n")
	}
	if len(facts) > 40 {
		facts = facts[len(facts)-40:]
	}
	for _, n := range facts {
		fmt.Fprintf(&b, "- %s\n", oneLine(payloadField(n.Payload, "text")))
	}

	findings, _ := r.eng.Findings(ctx)
	b.WriteString("\n## Verified findings\n")
	if len(findings) == 0 {
		b.WriteString("(none yet)\n")
	}
	for _, f := range findings {
		fmt.Fprintf(&b, "- [%s] %s\n", f.Severity, f.Title)
	}
	return b.String(), nil
}

func payloadField(raw json.RawMessage, key string) string {
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return ""
	}
	if s, ok := m[key].(string); ok {
		return s
	}
	return ""
}

func list(xs []string) string {
	if len(xs) == 0 {
		return "(none)"
	}
	return strings.Join(xs, ", ")
}

func asDenied(err error) *scope.DeniedError {
	var d *scope.DeniedError
	if errors.As(err, &d) {
		return d
	}
	return nil
}

// usageNote is " (N calls, Xk in / Yk out)" for a node, for the run log.
func (r *run) usageNote(ctx context.Context, nodeID int64) string {
	u, err := r.eng.NodeUsage(ctx, nodeID)
	if err != nil || u.Calls == 0 {
		return ""
	}
	return fmt.Sprintf(" (%d calls, %s in, %s cached / %s out)", u.Calls, kTokens(u.InputTokens), kTokens(u.CacheRead), kTokens(u.OutputTokens))
}

// kTokens prints a token count compactly: 950, 12.3k, 1.20M.
func kTokens(n int) string {
	switch {
	case n >= 1_000_000:
		return fmt.Sprintf("%.2fM", float64(n)/1e6)
	case n >= 1000:
		return fmt.Sprintf("%.1fk", float64(n)/1e3)
	}
	return fmt.Sprint(n)
}

// maxKnownRequests bounds the "already fetched" list in a worker's task.
const maxKnownRequests = 40

// knownRequests lists the latest recorded request per method and URL, so a
// worker searches what earlier workers fetched (a spec, a bundle, a login
// response with its token) instead of fetching it again.
func (r *run) knownRequests(ctx context.Context) string {
	refs, err := r.eng.RecentRequests(ctx, maxKnownRequests)
	if err != nil || len(refs) == 0 {
		return ""
	}
	var b strings.Builder
	for _, x := range refs {
		size := ""
		if n := r.blobs.Size(x.RespBodySHA); n >= 0 {
			size = fmt.Sprintf(", %d bytes", n)
		}
		u := x.URL
		if len(u) > 160 {
			u = u[:157] + "..."
		}
		fmt.Fprintf(&b, "- exchange %d: %s %s -> %d%s\n", x.ID, x.Method, u, x.Status, size)
	}
	return b.String()
}
