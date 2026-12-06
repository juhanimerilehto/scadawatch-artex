// Package report renders an engagement as Markdown from what the store holds.
// It is deterministic: no model writes the report, so every claim in it is
// backed by a recorded exchange.
package report

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"

	"github.com/juhanimerilehto/artex-lite-hornet/internal/evidence"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/recorder"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/store"
)

// maxExcerpt bounds the response excerpt printed per piece of evidence.
const maxExcerpt = 1200

// Write renders the engagement report to w.
func Write(ctx context.Context, w io.Writer, eng *store.Engagement, blobs *recorder.Blobs) error {
	info, err := eng.Info(ctx)
	if err != nil {
		return err
	}
	findings, err := eng.Findings(ctx)
	if err != nil {
		return err
	}
	intents, err := eng.Nodes(ctx, "intent")
	if err != nil {
		return err
	}
	calls, err := eng.ToolCalls(ctx)
	if err != nil {
		return err
	}
	tokens, _ := eng.TotalTokens(ctx)
	chain := "intact"
	if err := eng.VerifyAuditChain(ctx); err != nil {
		chain = "BROKEN: " + err.Error()
	}

	fmt.Fprintf(w, "# Security test report: %s\n\n", info.Name)
	fmt.Fprintf(w, "| | |\n|---|---|\n| Mode | %s |\n| Started | %s |\n| State | %s |\n| Goal | %s |\n",
		info.Mode, info.CreatedAt.Format("2006-01-02 15:04"), info.State, cell(info.Goal))
	fmt.Fprintf(w, "| Intents run | %d |\n| Tool calls | %d (audit chain %s) |\n| LLM tokens | %d |\n\n",
		countRun(intents), len(calls), chain, tokens)

	fmt.Fprintf(w, "## Findings (%d)\n\n", len(findings))
	if len(findings) == 0 {
		fmt.Fprintln(w, "No verified findings.")
	} else {
		fmt.Fprintln(w, "| # | Severity | Title |\n|---|---|---|")
		for i, f := range findings {
			fmt.Fprintf(w, "| %d | %s | %s |\n", i+1, f.Severity, cell(f.Title))
		}
		for i, f := range findings {
			fmt.Fprintf(w, "\n### %d. %s\n\n**Severity:** %s · **Status:** %s · **Finding ID:** %d\n\n%s\n", i+1, f.Title, f.Severity, f.Status, f.ID, f.Description)
			for _, g := range evidence.GroupByExchange(f.Evidence) {
				if err := writeEvidence(ctx, w, eng, blobs, g); err != nil {
					return err
				}
			}
		}
	}

	fmt.Fprintln(w, "\n## Work log")
	for _, n := range intents {
		if n.State == "deleted" {
			continue
		}
		state := n.State
		if n.BlockedReason != "" {
			state += ": " + n.BlockedReason
		}
		fmt.Fprintf(w, "\n- **#%d %s** (%s)", n.ID, field(n.Payload, "title"), state)
		if res := field(n.Payload, "result"); res != "" {
			fmt.Fprintf(w, ": %s", strings.Join(strings.Fields(res), " "))
		}
	}
	if err := writeUsage(ctx, w, eng, intents); err != nil {
		return err
	}
	denied := deniedCalls(calls)
	if len(denied) > 0 {
		fmt.Fprintf(w, "\n\n## Blocked actions (%d)\n\n", len(denied))
		fmt.Fprintln(w, "| Tool | Decided by | Reason |\n|---|---|---|")
		for _, c := range denied {
			fmt.Fprintf(w, "| %s | %s | %s |\n", c.Tool, c.DecidedBy, cell(c.Reason))
		}
	}
	fmt.Fprintln(w)
	return nil
}

// writeEvidence prints one exchange once, with all of its quotes and one
// excerpt that shows each of them.
func writeEvidence(ctx context.Context, w io.Writer, eng *store.Engagement, blobs *recorder.Blobs, g evidence.Group) error {
	x, err := eng.Exchange(ctx, g.ExchangeID)
	if err != nil {
		return err
	}
	body, _ := blobs.Get(x.RespBodySHA)
	text := evidence.Excerpt(recorder.ResponseText(x, body), g.Quotes, maxExcerpt)
	fmt.Fprintf(w, "\n**Evidence: exchange %d**, %s %s (%d %s)\n\n", x.ID, x.Method, x.URL, x.Status, http.StatusText(x.Status))
	for _, q := range g.Quotes {
		fmt.Fprintf(w, "- quote: %s\n", inlineCode(q))
	}
	fence := "```"
	for strings.Contains(text, fence) {
		fence += "`"
	}
	fmt.Fprintf(w, "\n%shttp\n%s\n%s\n", fence, text, fence)
	return nil
}

// inlineCode wraps s in a backtick run longer than any inside it.
func inlineCode(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	tick := "`"
	for strings.Contains(s, tick) {
		tick += "`"
	}
	if strings.HasPrefix(s, "`") || strings.HasSuffix(s, "`") {
		return tick + " " + s + " " + tick
	}
	return tick + s + tick
}

func deniedCalls(calls []store.ToolCall) []store.ToolCall {
	var out []store.ToolCall
	for _, c := range calls {
		if c.Decision == "deny" {
			out = append(out, c)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func countRun(intents []store.Node) int {
	n := 0
	for _, i := range intents {
		if i.State != "open" && i.State != "deleted" {
			n++
		}
	}
	return n
}

func cell(s string) string {
	return strings.ReplaceAll(strings.Join(strings.Fields(s), " "), "|", "\\|")
}

func field(raw []byte, key string) string {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return ""
	}
	v, _ := m[key].(string)
	return v
}

// writeUsage prints model use per planner and intent, to show where tokens
// went: input (context re-sent each call) versus output (incl. reasoning).
func writeUsage(ctx context.Context, w io.Writer, eng *store.Engagement, intents []store.Node) error {
	usage, err := eng.UsageByNode(ctx)
	if err != nil || len(usage) == 0 {
		return err
	}
	title := map[int64]string{}
	state := map[int64]string{}
	for _, n := range intents {
		title[n.ID] = field(n.Payload, "title")
		state[n.ID] = n.State
	}
	var total store.Usage
	for _, u := range usage {
		total.Calls += u.Calls
		total.InputTokens += u.InputTokens
		total.OutputTokens += u.OutputTokens
		total.CacheRead += u.CacheRead
	}
	fmt.Fprintf(w, "\n\n## Token use\n\n")
	fmt.Fprint(w, "Input includes cached tokens (context the provider had already seen, usually billed lower). Per call is input + output per model call.\n\n")
	fmt.Fprintln(w, "| Who | State | Calls | Input | Cached | Output | Per call | Share |\n|---|---|--:|--:|--:|--:|--:|--:|")
	row := func(who, st string, u store.Usage) {
		per := 0
		if u.Calls > 0 {
			per = u.Total() / u.Calls
		}
		share := 0.0
		if total.Total() > 0 {
			share = 100 * float64(u.Total()) / float64(total.Total())
		}
		fmt.Fprintf(w, "| %s | %s | %d | %d | %d | %d | %d | %.0f%% |\n", cell(who), st, u.Calls, u.InputTokens, u.CacheRead, u.OutputTokens, per, share)
	}
	for _, u := range usage {
		if u.NodeID == 0 {
			row("Planner", "", u)
			continue
		}
		row(fmt.Sprintf("#%d %s", u.NodeID, title[u.NodeID]), state[u.NodeID], u)
	}
	row("**Total**", "", total)
	return nil
}
