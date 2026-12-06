package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/Autumn-27/norma/tool"

	"github.com/juhanimerilehto/artex-lite-hornet/internal/browser"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/guard"
)

// Operator is asked to act in the browser window, for example to sign in.
type Operator interface {
	// Handoff blocks until the operator is done; false means they declined.
	Handoff(ctx context.Context, nodeID int64, message string) bool
}

// maxPageToModel bounds the page summary the model sees per action.
const maxPageToModel = 8000

func (r *run) browserTools(nodeID int64) []tool.CoreTool {
	b := r.Browser
	b.SetNode(nodeID)
	return []tool.CoreTool{
		r.guard.Wrap(tool.Build(tool.Spec{
			Name:        "browser_navigate",
			Description: "Open an in-scope URL in the browser (with the operator's signed-in session). Returns the exchanges recorded and the page's text, links and forms.",
			Schema:      obj(map[string]any{"url": str("absolute http(s) URL")}, "url"),
			Run: func(ctx context.Context, input json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
				v, err := decode[struct {
					URL string `json:"url"`
				}](input)
				if err != nil {
					return tool.Errorf(err.Error()), nil
				}
				out, err := b.Navigate(ctx, v.URL)
				if d := asDenied(err); d != nil {
					r.logf("[worker #%d] BLOCKED browser %s: %s", nodeID, v.URL, d.Decision.Reason)
					return tool.Result{}, d
				}
				return r.browserResult(ctx, nodeID, "navigate "+v.URL, out, err)
			},
		}), nodeID, func(input json.RawMessage) (guard.Action, error) {
			var v struct {
				URL string `json:"url"`
			}
			if err := json.Unmarshal(input, &v); err != nil {
				return guard.Action{}, err
			}
			u, err := url.Parse(v.URL)
			if err != nil || u.Host == "" {
				return guard.Action{}, fmt.Errorf("url must be absolute, got %q", v.URL)
			}
			return guard.Action{Class: guard.Read, Key: "browser_navigate " + u.Hostname(), Summary: "open " + v.URL}, nil
		}),

		r.guard.Wrap(tool.Build(tool.Spec{
			Name:        "browser_click",
			Description: "Click the first element matching a CSS selector. May submit a form or change state on the target.",
			Schema:      obj(map[string]any{"selector": str("CSS selector, e.g. #loginButton or button[type=submit]")}, "selector"),
			Run: func(ctx context.Context, input json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
				v, err := decode[struct {
					Selector string `json:"selector"`
				}](input)
				if err != nil {
					return tool.Errorf(err.Error()), nil
				}
				out, err := b.Click(ctx, v.Selector)
				return r.browserResult(ctx, nodeID, "click "+v.Selector, out, err)
			},
		}), nodeID, func(input json.RawMessage) (guard.Action, error) {
			var v struct {
				Selector string `json:"selector"`
			}
			if err := json.Unmarshal(input, &v); err != nil || strings.TrimSpace(v.Selector) == "" {
				return guard.Action{}, fmt.Errorf("selector is required")
			}
			return guard.Action{Class: guard.Write, Key: "browser_click " + v.Selector, Summary: "click " + v.Selector + " in the browser"}, nil
		}),

		r.guard.Wrap(tool.Build(tool.Spec{
			Name:        "browser_fill",
			Description: "Type a value into the input matching a CSS selector (replaces its current value). Sends nothing by itself.",
			Schema:      obj(map[string]any{"selector": str("CSS selector"), "value": str("text to type")}, "selector", "value"),
			Run: func(ctx context.Context, input json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
				v, err := decode[struct {
					Selector string `json:"selector"`
					Value    string `json:"value"`
				}](input)
				if err != nil {
					return tool.Errorf(err.Error()), nil
				}
				out, err := b.Fill(ctx, v.Selector, v.Value)
				return r.browserResult(ctx, nodeID, "fill "+v.Selector, out, err)
			},
		}), nodeID, internal("browser_fill")),

		r.guard.Wrap(tool.Build(tool.Spec{
			Name:        "browser_page",
			Description: "Read the current page again: text, links, forms and inputs.",
			Schema:      obj(map[string]any{}),
			Run: func(ctx context.Context, _ json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
				page, err := b.Page(ctx)
				if err != nil {
					return tool.Errorf("browser: " + err.Error()), nil
				}
				return tool.Text(clip(page, maxPageToModel)), nil
			},
		}), nodeID, internal("browser_page")),

		r.guard.Wrap(tool.Build(tool.Spec{
			Name:        "browser_handoff",
			Description: "Ask the operator to do something in the browser window themselves, such as signing in or solving a CAPTCHA or 2FA prompt. Returns when they are done.",
			Schema:      obj(map[string]any{"request": str("what the operator should do, in one sentence")}, "request"),
			Run: func(ctx context.Context, input json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
				v, err := decode[struct {
					Request string `json:"request"`
				}](input)
				if err != nil || strings.TrimSpace(v.Request) == "" {
					return tool.Errorf("request is required"), nil
				}
				if b.Headless() || r.Operator == nil {
					return tool.Errorf("no operator can act in the browser (headless or unattended run); continue without it or finish"), nil
				}
				if !r.Operator.Handoff(ctx, nodeID, v.Request) {
					return tool.Errorf("The operator declined. Do not ask again for this intent."), nil
				}
				page, err := b.Page(ctx)
				if err != nil {
					return tool.Text("The operator is done. (Could not read the page: " + err.Error() + ")"), nil
				}
				return tool.Text("The operator is done. Current page:\n" + clip(page, maxPageToModel)), nil
			},
		}), nodeID, internal("browser_handoff")),
	}
}

func (r *run) browserResult(ctx context.Context, nodeID int64, what string, out *browser.Outcome, err error) (tool.Result, error) {
	if out == nil {
		return tool.Errorf("browser: " + err.Error()), nil
	}
	var b strings.Builder
	if err != nil {
		fmt.Fprintf(&b, "action error: %v\n", err)
	}
	fmt.Fprintf(&b, "url: %s\ntitle: %s\n", out.URL, out.Title)
	if len(out.Exchanges) == 0 {
		b.WriteString("exchanges recorded: none\n")
	} else {
		b.WriteString("exchanges recorded (quote these in report_finding):\n")
		for _, x := range out.Exchanges {
			fmt.Fprintf(&b, "- exchange_id %d: %s %s -> %d\n", x.ID, x.Method, x.URL, x.Status)
		}
	}
	if len(out.Blocked) > 0 {
		fmt.Fprintf(&b, "the page asked for these out-of-scope URLs; the scope gate blocked them: %s\n", strings.Join(out.Blocked, "; "))
	}
	r.logf("[worker #%d] browser %s -> %s (%d exchanges, %d blocked)", nodeID, what, out.URL, len(out.Exchanges), len(out.Blocked))
	if page, perr := r.Browser.Page(ctx); perr == nil {
		b.WriteString("\npage:\n")
		b.WriteString(clip(page, maxPageToModel))
	}
	return tool.Text(b.String()), nil
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + fmt.Sprintf("\n[... %d more characters]", len(s)-n)
}
