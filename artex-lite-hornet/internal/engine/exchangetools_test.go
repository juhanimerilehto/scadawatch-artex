package engine

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/juhanimerilehto/artex-lite-hornet/internal/guard"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/recorder"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/store"
)

func TestSearchAndReadExchange(t *testing.T) {
	f := newFixture(t, "lab")
	ctx := context.Background()
	body := strings.Repeat("var a=1;", 60000) + `fetch("/rest/user/login",{method:"POST"});fetch("/api/Users/")` + strings.Repeat("x", 5000)
	sha, _ := f.blobs.Put([]byte(body))
	id, err := f.eng.RecordExchange(ctx, store.Exchange{Source: "http", Method: "GET", URL: "http://127.0.0.1/main.js",
		Host: "127.0.0.1", Status: 200, RespHeaders: map[string][]string{"Content-Type": {"application/javascript"}}, RespBodySHA: sha, StartedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	r := &run{eng: f.eng, blobs: f.blobs, guard: guard.New(f.eng, "lab", nil)}
	call := func(name string, in map[string]any) string {
		raw, _ := json.Marshal(in)
		var out string
		switch name {
		case "search":
			res, err := r.searchExchangeTool(0).Call(ctx, raw, nil)
			if err != nil {
				t.Fatal(err)
			}
			out = res.Flatten()
		case "read":
			res, err := r.readExchangeTool(0).Call(ctx, raw, nil)
			if err != nil {
				t.Fatal(err)
			}
			out = res.Flatten()
		}
		return out
	}

	got := call("search", map[string]any{"exchange_id": id, "pattern": `/(api|rest)/[A-Za-z/]+`, "context": 20})
	if !strings.Contains(got, "2 matches") || !strings.Contains(got, "/rest/user/login") || !strings.Contains(got, "/api/Users/") {
		t.Fatalf("search:\n%s", got)
	}
	at := strings.Index(got, "\n@")
	if at < 0 {
		t.Fatalf("no offset in %s", got)
	}
	var off int
	for _, c := range got[at+2:] {
		if c < '0' || c > '9' {
			break
		}
		off = off*10 + int(c-'0')
	}
	read := call("read", map[string]any{"exchange_id": id, "offset": off, "length": 16})
	if !strings.Contains(read, "/rest/user/login") {
		t.Fatalf("read at the search offset:\n%s", read)
	}
	if bad := call("search", map[string]any{"exchange_id": id, "pattern": `(`}); !strings.Contains(bad, "bad pattern") {
		t.Fatalf("bad regex: %s", bad)
	}
	if many := call("search", map[string]any{"exchange_id": id, "pattern": `var`, "max_matches": 1000}); !strings.Contains(many, "showing the first ") || strings.Count(many, "\n@") > maxMatches {
		t.Fatalf("match cap: %s", many[:200])
	}
	if past := call("read", map[string]any{"exchange_id": id, "offset": 10_000_000}); !strings.Contains(past, "past the end") {
		t.Fatalf("read past end: %s", past)
	}
	if calls, _ := f.eng.ToolCalls(ctx); len(calls) != 5 {
		t.Fatalf("audit rows = %d, want 5", len(calls))
	}
}

func TestSearchAcrossExchangesAndPreview(t *testing.T) {
	f := newFixture(t, "lab")
	ctx := context.Background()
	put := func(url, body string) int64 {
		sha, _ := f.blobs.Put([]byte(body))
		id, err := f.eng.RecordExchange(ctx, store.Exchange{Source: "http", Method: "GET", URL: url, Host: "127.0.0.1", Status: 200, RespBodySHA: sha, StartedAt: time.Now()})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	main := put("http://127.0.0.1/main.js", `x;fetch("/rest/basket/1");y`)
	put("http://127.0.0.1/main.js", `x;fetch("/rest/basket/1");y`) // same body again: searched once
	chunk := put("http://127.0.0.1/chunk-AB.js", `a;fetch("/api/Recycles");b`)
	put("http://127.0.0.1/index.html", `<script src="/rest/not-a-js-file">`)
	put("http://127.0.0.1/100%_off.JS", `no api here`)

	refs, err := f.eng.FindExchanges(ctx, ".js", 30)
	if err != nil || len(refs) != 3 {
		t.Fatalf("FindExchanges = %+v, %v; want 3 (duplicate body dropped, case-insensitive)", refs, err)
	}
	if refs, _ := f.eng.FindExchanges(ctx, "100%_", 30); len(refs) != 1 {
		t.Fatalf("%% and _ must match literally, got %d", len(refs))
	}

	r := &run{eng: f.eng, blobs: f.blobs, guard: guard.New(f.eng, "lab", nil)}
	search := func(in map[string]any) (string, bool) {
		raw, _ := json.Marshal(in)
		res, err := r.searchExchangeTool(0).Call(ctx, raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten(), res.IsError
	}
	got, _ := search(map[string]any{"url_contains": ".js", "pattern": `/(api|rest)/[A-Za-z0-9/]+`})
	for _, want := range []string{"searched 3 responses: 2 matches", "/rest/basket/1", "/api/Recycles", "chunk-AB.js"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "not-a-js-file") || strings.Count(got, "/rest/basket/1") != 1 {
		t.Fatalf("searched the wrong set:\n%s", got)
	}
	_ = main
	_ = chunk
	if got, isErr := search(map[string]any{"url_contains": ".css", "pattern": "x"}); !isErr || !strings.Contains(got, "no stored response") {
		t.Fatalf("no-match url: %q", got)
	}
	if _, isErr := search(map[string]any{"pattern": "x"}); !isErr {
		t.Fatal("a search without exchange_id or url_contains must fail")
	}
}

func TestPreviewAndWindowsNull(t *testing.T) {
	res := &recorder.Result{ExchangeID: 9, Status: 200, Body: []byte(strings.Repeat("ä", 5000))}
	if out := renderResponse(res, 0); !strings.Contains(out, "[body: 10000 bytes stored, not shown") || strings.Contains(out, "ä") {
		t.Fatalf("preview 0:\n%s", out)
	}
	out := renderResponse(res, 101)
	if !utf8.ValidString(out) || !strings.Contains(out, "exchange_id 9") {
		t.Fatalf("preview cut a rune or lost the pointer:\n%s", out)
	}
	if got := windowsNull([]string{"-o", "/dev/null", "/dev/nullx"}); strings.Join(got, " ") != "-o NUL /dev/nullx" {
		t.Fatalf("windowsNull = %v", got)
	}
}
