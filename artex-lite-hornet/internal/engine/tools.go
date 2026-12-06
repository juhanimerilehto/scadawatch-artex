package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/norma/tool"

	"github.com/juhanimerilehto/artex-lite-hornet/internal/guard"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/recorder"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/store"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/version"
)

// maxBodyToModel bounds how much of a response body the model sees. The full
// body (up to recorder.MaxBody) is still stored as evidence.
const maxBodyToModel = 6000

func obj(props map[string]any, required ...string) map[string]any {
	return map[string]any{"type": "object", "properties": props, "required": required, "additionalProperties": false}
}

func str(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }

func decode[T any](input json.RawMessage) (T, error) {
	var v T
	err := json.Unmarshal(input, &v)
	return v, err
}

func internal(name string) guard.Classifier {
	return func(json.RawMessage) (guard.Action, error) {
		return guard.Action{Class: guard.Internal, Key: name, Summary: name}, nil
	}
}

// ---- worker tools ----------------------------------------------------------

type httpInput struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
	Preview *int              `json:"preview"`
}

var readMethods = map[string]bool{"GET": true, "HEAD": true, "OPTIONS": true}

func parseHTTP(input json.RawMessage) (httpInput, *url.URL, error) {
	in, err := decode[httpInput](input)
	if err != nil {
		return in, nil, err
	}
	in.Method = strings.ToUpper(strings.TrimSpace(in.Method))
	if in.Method == "" {
		in.Method = "GET"
	}
	u, err := url.Parse(in.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return in, nil, fmt.Errorf("url must be an absolute http(s) URL, got %q", in.URL)
	}
	return in, u, nil
}

func classifyHTTP(input json.RawMessage) (guard.Action, error) {
	in, u, err := parseHTTP(input)
	if err != nil {
		return guard.Action{}, err
	}
	class := guard.Write
	if readMethods[in.Method] {
		class = guard.Read
	}
	a := guard.Action{
		Class:   class,
		Key:     "http_request " + in.Method + " " + u.Hostname(),
		Summary: in.Method + " " + u.String(),
	}
	for k := range in.Headers {
		if strings.EqualFold(k, "host") {
			a.Deny, a.DenyBy = "setting the Host header is not allowed; put the host in the URL", "rule"
		}
	}
	return a, nil
}

func (r *run) httpTool(nodeID int64) tool.CoreTool {
	t := tool.Build(tool.Spec{
		Name: "http_request",
		Description: "Send one HTTP request to an in-scope target and get the recorded response with its exchange_id. Redirects are returned, not followed. " +
			"The whole response is stored; preview sets how much of the body you see now (default and max 6000 bytes). " +
			"Use preview 0 for large files such as JavaScript bundles, then search them with search_exchange.",
		Schema: obj(map[string]any{
			"method":  map[string]any{"type": "string", "enum": []string{"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}},
			"url":     str("absolute http(s) URL"),
			"headers": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
			"body":    str("request body (optional)"),
			"preview": map[string]any{"type": "integer", "minimum": 0, "maximum": maxBodyToModel, "description": "bytes of the body to show (default 6000; 0: headers and size only)"},
		}, "method", "url"),
		Run: func(ctx context.Context, input json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			in, u, err := parseHTTP(input)
			if err != nil {
				return tool.Errorf(err.Error()), nil
			}
			var body *strings.Reader
			if in.Body != "" {
				body = strings.NewReader(in.Body)
			}
			var req *http.Request
			if body != nil {
				req, err = http.NewRequest(in.Method, u.String(), body)
			} else {
				req, err = http.NewRequest(in.Method, u.String(), nil)
			}
			if err != nil {
				return tool.Errorf(err.Error()), nil
			}
			req.Header.Set("User-Agent", "artex-lite-hornet/"+version.Version)
			for k, v := range in.Headers {
				if strings.EqualFold(k, "host") {
					return tool.Errorf("setting the Host header is not allowed; put the host in the URL"), nil
				}
				req.Header.Set(k, v)
			}
			res, err := r.rec.Do(ctx, nodeID, req)
			if err != nil {
				if denied := asDenied(err); denied != nil {
					r.logf("[worker #%d] BLOCKED %s %s: %s", nodeID, in.Method, u, denied.Decision.Reason)
					return tool.Result{}, denied
				}
				return tool.Errorf("request failed: " + err.Error()), nil
			}
			r.logf("[worker #%d] %s %s -> %d (exchange %d)", nodeID, in.Method, u, res.Status, res.ExchangeID)
			preview := maxBodyToModel
			if in.Preview != nil {
				preview = min(max(0, *in.Preview), maxBodyToModel)
			}
			return tool.Text(renderResponse(res, preview)), nil
		},
	})
	return r.guard.Wrap(t, nodeID, classifyHTTP)
}

func renderResponse(res *recorder.Result, preview int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "exchange_id: %d\nHTTP %d %s\n", res.ExchangeID, res.Status, http.StatusText(res.Status))
	names := make([]string, 0, len(res.Header))
	for k := range res.Header {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		for _, v := range res.Header[k] {
			fmt.Fprintf(&b, "%s: %s\n", k, v)
		}
	}
	b.WriteString("\n")
	switch {
	case len(res.Body) == 0:
		b.WriteString("[empty body]")
	case !utf8.Valid(res.Body):
		fmt.Fprintf(&b, "[binary body, %d bytes]", len(res.Body))
	case preview == 0:
		fmt.Fprintf(&b, "[body: %d bytes stored, not shown; use search_exchange or read_exchange with exchange_id %d]", len(res.Body), res.ExchangeID)
	case len(res.Body) > preview:
		b.Write(utf8Prefix(res.Body, preview))
		fmt.Fprintf(&b, "\n[... %d more bytes stored; use search_exchange or read_exchange with exchange_id %d]", len(res.Body)-preview, res.ExchangeID)
	default:
		b.Write(res.Body)
	}
	if res.Truncated {
		fmt.Fprintf(&b, "\n[response larger than %d bytes; the rest was not stored]", recorder.MaxBody)
	}
	return b.String()
}

var assetTypes = []string{"root_domain", "subdomain", "ip", "service", "app", "endpoint"}

func (r *run) recordAssetTool(nodeID int64) tool.CoreTool {
	type in struct {
		Type string `json:"type"`
		Key  string `json:"key"`
	}
	t := tool.Build(tool.Spec{
		Name:        "record_asset",
		Description: "Record a host, service, app or endpoint you found, anchored to the current intent.",
		Schema: obj(map[string]any{
			"type": map[string]any{"type": "string", "enum": assetTypes},
			"key":  str("normalized identity: host name, IP, host:port, base URL, or METHOD URL for an endpoint"),
		}, "type", "key"),
		Run: func(ctx context.Context, input json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			v, err := decode[in](input)
			if err != nil || strings.TrimSpace(v.Key) == "" {
				return tool.Errorf("type and key are required"), nil
			}
			id, err := r.eng.UpsertAsset(ctx, v.Type, strings.TrimSpace(v.Key), 0)
			if err != nil {
				return tool.Errorf(err.Error()), nil
			}
			if err := r.eng.Anchor(ctx, nodeID, id); err != nil {
				return tool.Errorf(err.Error()), nil
			}
			return tool.Text(fmt.Sprintf("asset %d recorded", id)), nil
		},
	})
	return r.guard.Wrap(t, nodeID, internal("record_asset"))
}

func (r *run) recordFactTool(nodeID int64) tool.CoreTool {
	type in struct {
		Text string `json:"text"`
	}
	t := tool.Build(tool.Spec{
		Name:        "record_fact",
		Description: "Record one observation the planner should know: technology, behaviour, a dead end.",
		Schema:      obj(map[string]any{"text": str("one self-contained observation")}, "text"),
		Run: func(ctx context.Context, input json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			v, err := decode[in](input)
			if err != nil || strings.TrimSpace(v.Text) == "" {
				return tool.Errorf("text is required"), nil
			}
			id, err := r.eng.AddNode(ctx, store.NewNode{Kind: "fact", Payload: map[string]string{"text": v.Text}, Origin: "worker"})
			if err != nil {
				return tool.Errorf(err.Error()), nil
			}
			if err := r.eng.AddEdge(ctx, nodeID, id, "yields"); err != nil {
				return tool.Errorf(err.Error()), nil
			}
			r.logf("[worker #%d] fact: %s", nodeID, oneLine(v.Text))
			return tool.Text(fmt.Sprintf("fact %d recorded", id)), nil
		},
	})
	return r.guard.Wrap(t, nodeID, internal("record_fact"))
}

type findingInput struct {
	Distinct    bool   `json:"distinct"`
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	Description string `json:"description"`
	Evidence    []struct {
		ExchangeID int64  `json:"exchange_id"`
		Quote      string `json:"quote"`
	} `json:"evidence"`
}

func (r *run) reportFindingTool(nodeID int64) tool.CoreTool {
	t := tool.Build(tool.Spec{
		Name:        "report_finding",
		Description: "Report a demonstrated security issue. Accepted only if every quote appears verbatim in the response of its exchange.",
		Schema: obj(map[string]any{
			"title":       str("short name of the issue"),
			"severity":    map[string]any{"type": "string", "enum": []string{"info", "low", "medium", "high", "critical"}},
			"description": str("what the issue is, how it was shown, impact, and a fix"),
			"distinct":    map[string]any{"type": "boolean", "description": "set true only when told this overlaps an existing finding and it really is a different issue"},
			"evidence": map[string]any{
				"type":     "array",
				"minItems": 1,
				"items": obj(map[string]any{
					"exchange_id": map[string]any{"type": "integer"},
					"quote":       str("exact text from that exchange's response"),
				}, "exchange_id", "quote"),
			},
		}, "title", "severity", "description", "evidence"),
		Run: func(ctx context.Context, input json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			v, err := decode[findingInput](input)
			if err != nil || strings.TrimSpace(v.Title) == "" || len(v.Evidence) == 0 {
				return tool.Errorf("title, severity, description and at least one evidence item are required"), nil
			}
			var failed []string
			var evidence []store.Evidence
			host := ""
			for _, ev := range v.Evidence {
				ok, err := recorder.VerifyQuote(ctx, r.eng, r.blobs, ev.ExchangeID, ev.Quote)
				if err != nil || !ok {
					failed = append(failed, fmt.Sprintf("exchange %d: quote %q not found in its response", ev.ExchangeID, ev.Quote))
					continue
				}
				if host == "" {
					if x, err := r.eng.Exchange(ctx, ev.ExchangeID); err == nil {
						host = x.Host
					}
				}
				evidence = append(evidence, store.Evidence{ExchangeID: ev.ExchangeID, Quote: ev.Quote})
			}
			if len(failed) > 0 {
				return tool.Errorf("Finding not accepted. Copy quotes exactly from the recorded response:\n- " + strings.Join(failed, "\n- ")), nil
			}
			if !v.Distinct {
				if overlap := r.overlappingFindings(ctx, evidence); overlap != "" {
					return tool.Errorf("Not recorded: existing findings already rest on the same requests:\n" + overlap +
						"\nIf this is the same issue, do not report it again. If it is a different issue, call report_finding again with distinct=true."), nil
				}
			}
			fp := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(v.Title)) + "|" + host))
			f := store.Finding{NodeID: nodeID, Title: v.Title, Severity: v.Severity, Status: "verified",
				Fingerprint: hex.EncodeToString(fp[:8]), Description: v.Description, Evidence: evidence}
			id, err := r.eng.AddFinding(ctx, f)
			if errors.Is(err, store.ErrDuplicateFinding) {
				return tool.Text(fmt.Sprintf("Already reported as finding %d; not added again.", id)), nil
			}
			if err != nil {
				return tool.Errorf(err.Error()), nil
			}
			fnode, err := r.eng.AddNode(ctx, store.NewNode{Kind: "finding", Payload: map[string]any{"finding_id": id, "title": v.Title}, Origin: "worker"})
			if err == nil {
				_ = r.eng.AddEdge(ctx, nodeID, fnode, "yields")
			}
			r.logf("[worker #%d] FINDING %d (%s, verified): %s", nodeID, id, v.Severity, v.Title)
			return tool.Text(fmt.Sprintf("finding %d recorded as verified", id)), nil
		},
	})
	return r.guard.Wrap(t, nodeID, internal("report_finding"))
}

// ---- planner tools ---------------------------------------------------------

// maxIntentsPerRound caps how much work one planner round can queue.
const maxIntentsPerRound = 3

func (r *run) addIntentTool(goalID int64, added *[]int64) tool.CoreTool {
	type in struct {
		Title    string `json:"title"`
		Detail   string `json:"detail"`
		Priority int    `json:"priority"`
	}
	t := tool.Build(tool.Spec{
		Name:        "add_intent",
		Description: "Queue one focused, finishable task for a worker.",
		Schema: obj(map[string]any{
			"title":    str("the task in one line"),
			"detail":   str("what to do, where, and what done looks like"),
			"priority": map[string]any{"type": "integer", "minimum": 0, "maximum": 10},
		}, "title", "detail"),
		Run: func(ctx context.Context, input json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			v, err := decode[in](input)
			if err != nil || strings.TrimSpace(v.Title) == "" {
				return tool.Errorf("title and detail are required"), nil
			}
			if len(*added) >= maxIntentsPerRound {
				return tool.Errorf(fmt.Sprintf("at most %d intents per round; wait for results", maxIntentsPerRound)), nil
			}
			id, err := r.eng.AddNode(ctx, store.NewNode{Kind: "intent", Priority: v.Priority, Origin: "planner",
				Payload: map[string]string{"title": v.Title, "detail": v.Detail}})
			if err != nil {
				return tool.Errorf(err.Error()), nil
			}
			_ = r.eng.AddEdge(ctx, goalID, id, "spawns")
			*added = append(*added, id)
			r.logf("[planner] intent #%d: %s", id, oneLine(v.Title))
			return tool.Text(fmt.Sprintf("intent %d queued", id)), nil
		},
	})
	return r.guard.Wrap(t, 0, internal("add_intent"))
}

func (r *run) finishTool(summary *string) tool.CoreTool {
	type in struct {
		Summary string `json:"summary"`
	}
	t := tool.Build(tool.Spec{
		Name:        "finish",
		Description: "End the engagement: the goal is met or nothing worthwhile is left in scope.",
		Schema:      obj(map[string]any{"summary": str("what was done and found")}, "summary"),
		Run: func(_ context.Context, input json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			v, err := decode[in](input)
			if err != nil || strings.TrimSpace(v.Summary) == "" {
				return tool.Errorf("summary is required"), nil
			}
			*summary = v.Summary
			return tool.Text("engagement will finish after this round"), nil
		},
	})
	return r.guard.Wrap(t, 0, internal("finish"))
}

func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 140 {
		s = s[:137] + "..."
	}
	return s
}

// overlappingFindings lists existing findings whose evidence uses the same
// request (method and URL) as any of evidence.
func (r *run) overlappingFindings(ctx context.Context, evidence []store.Evidence) string {
	key := func(id int64) string {
		x, err := r.eng.Exchange(ctx, id)
		if err != nil {
			return ""
		}
		return x.Method + " " + x.URL
	}
	want := map[string]bool{}
	for _, ev := range evidence {
		if k := key(ev.ExchangeID); k != "" {
			want[k] = true
		}
	}
	existing, err := r.eng.Findings(ctx)
	if err != nil {
		return ""
	}
	var b strings.Builder
	for _, f := range existing {
		for _, ev := range f.Evidence {
			if k := key(ev.ExchangeID); want[k] {
				fmt.Fprintf(&b, "- finding %d [%s] %s (uses %s)\n", f.ID, f.Severity, f.Title, k)
				break
			}
		}
	}
	return b.String()
}

// utf8Prefix returns at most n bytes of b without splitting a rune.
func utf8Prefix(b []byte, n int) []byte {
	if n >= len(b) {
		return b
	}
	for n > 0 && !utf8.RuneStart(b[n]) {
		n--
	}
	return b[:n]
}
