// Package evidence groups a finding's quotes by exchange and cuts excerpts
// that show every quote, for the report and the UI.
package evidence

import (
	"html/template"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/juhanimerilehto/artex-lite-hornet/internal/store"
)

// Group is one exchange with the quotes bound to it, in report order.
type Group struct {
	ExchangeID int64
	Quotes     []string
}

// GroupByExchange keeps the order in which exchanges first appear and drops
// repeated quotes.
func GroupByExchange(ev []store.Evidence) []Group {
	var out []Group
	at := map[int64]int{}
	for _, e := range ev {
		i, ok := at[e.ExchangeID]
		if !ok {
			i = len(out)
			at[e.ExchangeID] = i
			out = append(out, Group{ExchangeID: e.ExchangeID})
		}
		if !contains(out[i].Quotes, e.Quote) {
			out[i].Quotes = append(out[i].Quotes, e.Quote)
		}
	}
	return out
}

// Gap separates excerpt windows that are not adjacent in the text.
const Gap = "\n…\n"

// Excerpt returns about n bytes of text: a window around the first
// occurrence of each quote, with overlapping windows merged. Text that fits
// in n is returned whole.
func Excerpt(text string, quotes []string, n int) string {
	if len(text) <= n {
		return text
	}
	type span struct{ lo, hi int }
	var spans []span
	for _, q := range quotes {
		if i := strings.Index(text, q); q != "" && i >= 0 {
			spans = append(spans, span{i, i + len(q)})
		}
	}
	if len(spans) == 0 {
		return cut(text, 0, n) + Gap[:len(Gap)-1]
	}
	qb := 0
	for _, s := range spans {
		qb += s.hi - s.lo
	}
	ctx := max(0, (n-qb)/(2*len(spans)))
	for i := range spans {
		spans[i].lo = max(0, spans[i].lo-ctx)
		spans[i].hi = min(len(text), spans[i].hi+ctx)
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].lo < spans[j].lo })
	merged := spans[:1]
	for _, s := range spans[1:] {
		last := &merged[len(merged)-1]
		if s.lo <= last.hi {
			last.hi = max(last.hi, s.hi)
		} else {
			merged = append(merged, s)
		}
	}
	var b strings.Builder
	if merged[0].lo > 0 {
		b.WriteString(Gap[1:])
	}
	for i, s := range merged {
		if i > 0 {
			b.WriteString(Gap)
		}
		b.WriteString(cut(text, s.lo, s.hi))
	}
	if merged[len(merged)-1].hi < len(text) {
		b.WriteString(Gap[:len(Gap)-1])
	}
	return b.String()
}

// Mark escapes text and wraps every occurrence of every quote in <mark>.
// Everything is escaped, so target content cannot inject markup.
func Mark(text string, quotes []string) template.HTML {
	type span struct{ lo, hi int }
	var spans []span
	for _, q := range quotes {
		if q == "" {
			continue
		}
		for off := 0; ; {
			i := strings.Index(text[off:], q)
			if i < 0 {
				break
			}
			spans = append(spans, span{off + i, off + i + len(q)})
			off += i + len(q)
		}
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].lo < spans[j].lo })
	esc := template.HTMLEscapeString
	var b strings.Builder
	pos := 0
	for _, s := range spans {
		if s.hi <= pos {
			continue
		}
		lo := max(s.lo, pos)
		b.WriteString(esc(text[pos:lo]))
		b.WriteString("<mark>" + esc(text[lo:s.hi]) + "</mark>")
		pos = s.hi
	}
	b.WriteString(esc(text[pos:]))
	return template.HTML(b.String()) //nolint:gosec // every part is escaped
}

// cut slices text[lo:hi], moved inward to rune boundaries.
func cut(text string, lo, hi int) string {
	for lo < hi && lo < len(text) && !utf8.RuneStart(text[lo]) {
		lo++
	}
	for hi > lo && hi < len(text) && !utf8.RuneStart(text[hi]) {
		hi--
	}
	return text[lo:hi]
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
