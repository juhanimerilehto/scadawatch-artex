package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/Autumn-27/norma/tool"

	"github.com/juhanimerilehto/artex-lite-hornet/internal/recorder"
)

// Limits for looking inside recorded exchanges, so a large response (a 1 MB
// JavaScript bundle) is searched and paged instead of re-downloaded or sliced.
const (
	maxReadChunk    = 8000
	defaultContext  = 120
	maxContext      = 600
	defaultMatches  = 20
	maxMatches      = 60
	maxSearchOutput = 9000
	maxSearchFiles  = 30 // exchanges searched by url_contains
)

// exchangeText is the stored response of an exchange as the quote check sees
// it: status line, headers, blank line, body (or "exit status" + output).
func (r *run) exchangeText(ctx context.Context, id int64) (string, error) {
	x, err := r.eng.Exchange(ctx, id)
	if err != nil {
		return "", err
	}
	body, err := r.blobs.Get(x.RespBodySHA)
	if err != nil {
		return "", err
	}
	return recorder.ResponseText(x, body), nil
}

func (r *run) searchExchangeTool(nodeID int64) tool.CoreTool {
	type in struct {
		ExchangeID  int64  `json:"exchange_id"`
		URLContains string `json:"url_contains"`
		Pattern     string `json:"pattern"`
		Context     int    `json:"context"`
		MaxMatches  int    `json:"max_matches"`
	}
	t := tool.Build(tool.Spec{
		Name: "search_exchange",
		Description: "Search recorded responses (headers and body) with a regular expression and get each match with surrounding text, its exchange and offset. " +
			"Give exchange_id for one response, or url_contains to search the newest responses whose URL contains that text (e.g. \".js\" for every JavaScript file fetched so far). " +
			"Use this to look inside large responses such as JavaScript bundles instead of downloading or slicing them. In results, \\n stands for a line break. Sends nothing to the target.",
		Schema: obj(map[string]any{
			"exchange_id":  map[string]any{"type": "integer", "description": "one exchange"},
			"url_contains": str("search every stored response whose URL contains this (case-insensitive)"),
			"pattern":      str(`RE2 regular expression, e.g. "/(api|rest)/[A-Za-z0-9_/]+" or "(?i)password"`),
			"context":      map[string]any{"type": "integer", "minimum": 0, "maximum": maxContext, "description": "characters shown on each side (default 120)"},
			"max_matches":  map[string]any{"type": "integer", "minimum": 1, "maximum": maxMatches},
		}, "pattern"),
		Run: func(ctx context.Context, input json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			v, err := decode[in](input)
			if err != nil {
				return tool.Errorf(err.Error()), nil
			}
			re, err := regexp.Compile(v.Pattern)
			if err != nil {
				return tool.Errorf("bad pattern: " + err.Error()), nil
			}
			var ids []int64
			switch {
			case v.ExchangeID > 0:
				ids = []int64{v.ExchangeID}
			case strings.TrimSpace(v.URLContains) != "":
				refs, err := r.eng.FindExchanges(ctx, strings.TrimSpace(v.URLContains), maxSearchFiles)
				if err != nil {
					return tool.Errorf(err.Error()), nil
				}
				if len(refs) == 0 {
					return tool.Errorf(fmt.Sprintf("no stored response has a URL containing %q", v.URLContains)), nil
				}
				for _, x := range refs {
					ids = append(ids, x.ID)
				}
			default:
				return tool.Errorf("give exchange_id or url_contains"), nil
			}
			ctxN := v.Context
			if ctxN <= 0 {
				ctxN = defaultContext
			}
			ctxN = min(ctxN, maxContext)
			limit := v.MaxMatches
			if limit <= 0 {
				limit = defaultMatches
			}
			limit = min(limit, maxMatches)
			var b strings.Builder
			shown, total, stopped := 0, 0, false
			for _, id := range ids {
				text, err := r.exchangeText(ctx, id)
				if err != nil {
					if len(ids) == 1 {
						return tool.Errorf(err.Error()), nil
					}
					continue
				}
				all := re.FindAllStringIndex(text, -1)
				total += len(all)
				if len(ids) > 1 && len(all) == 0 {
					continue
				}
				x, _ := r.eng.Exchange(ctx, id)
				fmt.Fprintf(&b, "exchange %d (%s %s): %d bytes, %d matches\n", id, x.Method, x.URL, len(text), len(all))
				for _, m := range all {
					if stopped {
						break
					}
					if shown >= limit || b.Len() > maxSearchOutput {
						stopped = true
						break
					}
					start, end := max(0, m[0]-ctxN), min(len(text), m[1]+ctxN)
					fmt.Fprintf(&b, "@%d: %s\n", m[0], oneLineRaw(text[start:end]))
					shown++
				}
				b.WriteString("\n")
			}
			if len(ids) > 1 {
				fmt.Fprintf(&b, "searched %d responses: %d matches in all", len(ids), total)
				if total == 0 {
					b.Reset()
					fmt.Fprintf(&b, "searched %d responses: no matches", len(ids))
				}
			}
			if stopped {
				fmt.Fprintf(&b, "\n[showing the first %d matches (output limit); narrow the pattern or use read_exchange]", shown)
			}
			return tool.Text(strings.TrimSpace(b.String())), nil
		},
	})
	return r.guard.Wrap(t, nodeID, internal("search_exchange"))
}

func (r *run) readExchangeTool(nodeID int64) tool.CoreTool {
	type in struct {
		ExchangeID int64 `json:"exchange_id"`
		Offset     int   `json:"offset"`
		Length     int   `json:"length"`
	}
	t := tool.Build(tool.Spec{
		Name:        "read_exchange",
		Description: fmt.Sprintf("Read part of a recorded response (headers and body) from a byte offset, up to %d bytes. Sends nothing to the target.", maxReadChunk),
		Schema: obj(map[string]any{
			"exchange_id": map[string]any{"type": "integer"},
			"offset":      map[string]any{"type": "integer", "minimum": 0},
			"length":      map[string]any{"type": "integer", "minimum": 1, "maximum": maxReadChunk},
		}, "exchange_id"),
		Run: func(ctx context.Context, input json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			v, err := decode[in](input)
			if err != nil {
				return tool.Errorf(err.Error()), nil
			}
			text, err := r.exchangeText(ctx, v.ExchangeID)
			if err != nil {
				return tool.Errorf(err.Error()), nil
			}
			if v.Offset >= len(text) {
				return tool.Errorf(fmt.Sprintf("offset %d is past the end (%d bytes)", v.Offset, len(text))), nil
			}
			n := v.Length
			if n <= 0 || n > maxReadChunk {
				n = maxReadChunk
			}
			end := min(len(text), v.Offset+n)
			return tool.Text(fmt.Sprintf("exchange %d, bytes %d-%d of %d:\n%s", v.ExchangeID, v.Offset, end, len(text), text[v.Offset:end])), nil
		},
	})
	return r.guard.Wrap(t, nodeID, internal("read_exchange"))
}

// oneLineRaw shows control characters visibly so a match reads on one line,
// while keeping the text exact enough to quote.
func oneLineRaw(s string) string {
	return strings.NewReplacer("\r", `\r`, "\n", `\n`, "\t", `\t`).Replace(s)
}
