package evidence

import (
	"strings"
	"testing"

	"github.com/juhanimerilehto/artex-lite-hornet/internal/store"
)

func TestGroupByExchange(t *testing.T) {
	g := GroupByExchange([]store.Evidence{{ExchangeID: 7, Quote: "a"}, {ExchangeID: 3, Quote: "b"}, {ExchangeID: 7, Quote: "c"}, {ExchangeID: 7, Quote: "a"}, {ExchangeID: 3, Quote: "d"}})
	if len(g) != 2 || g[0].ExchangeID != 7 || strings.Join(g[0].Quotes, ",") != "a,c" ||
		g[1].ExchangeID != 3 || strings.Join(g[1].Quotes, ",") != "b,d" {
		t.Fatalf("groups = %+v", g)
	}
}

func TestExcerptShowsEveryQuote(t *testing.T) {
	text := strings.Repeat("x", 5000) + "FIRST" + strings.Repeat("y", 5000) + "SECOND" + strings.Repeat("z", 5000)
	out := Excerpt(text, []string{"FIRST", "SECOND", "missing"}, 1000)
	if !strings.Contains(out, "FIRST") || !strings.Contains(out, "SECOND") {
		t.Fatalf("a quote is missing from the excerpt")
	}
	if len(out) > 1100 || strings.Count(out, "…") != 3 {
		t.Fatalf("excerpt is %d bytes with %d gaps", len(out), strings.Count(out, "…"))
	}
	// Close quotes share one window.
	near := strings.Repeat("x", 5000) + "AA" + strings.Repeat("y", 50) + "BB" + strings.Repeat("z", 5000)
	if got := Excerpt(near, []string{"AA", "BB"}, 400); strings.Count(got, "…") != 2 {
		t.Fatalf("close quotes were split: %q", got)
	}
	if Excerpt("short", []string{"x"}, 100) != "short" {
		t.Fatal("short text must come back whole")
	}
	// Never splits a rune.
	multi := strings.Repeat("ä", 3000) + "Q" + strings.Repeat("ö", 3000)
	if out := Excerpt(multi, []string{"Q"}, 501); !strings.Contains(out, "Q") || strings.ContainsRune(out, '�') {
		t.Fatal("bad cut around multibyte text")
	}
}

func TestMarkEscapesAndMarksAll(t *testing.T) {
	got := string(Mark(`<b>key</b> token=abc; token=abc <script>`, []string{"token=abc", "<b>"}))
	want := `<mark>&lt;b&gt;</mark>key&lt;/b&gt; <mark>token=abc</mark>; <mark>token=abc</mark> &lt;script&gt;`
	if got != want {
		t.Fatalf("Mark =\n%s\nwant\n%s", got, want)
	}
	// Overlapping quotes produce one mark, never nested tags.
	if got := string(Mark("abcdef", []string{"abcd", "cdef"})); got != "<mark>abcd</mark><mark>ef</mark>" {
		t.Fatalf("overlap = %s", got)
	}
}
