package report

import (
	"bytes"
	"context"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/juhanimerilehto/artex-lite-hornet/internal/recorder"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/store"
)

func TestReportGroupsEvidenceAndShowsTokenUse(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "ws.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	eng, err := st.CreateEngagement(ctx, "lab", store.ModeLab, "goal", []string{"127.0.0.1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	blobs := recorder.NewBlobs(filepath.Join(dir, "blobs"))
	a, _ := eng.AddNode(ctx, store.NewNode{Kind: "intent", Payload: map[string]string{"title": "Map the app"}})
	b, _ := eng.AddNode(ctx, store.NewNode{Kind: "intent", Payload: map[string]string{"title": "Read the bundle"}})
	sha, _ := blobs.Put([]byte("alpha beta gamma"))
	xid, _ := eng.RecordExchange(ctx, store.Exchange{NodeID: a, Source: "http", Method: "GET", URL: "http://127.0.0.1/",
		Host: "127.0.0.1", Status: 200, RespBodySHA: sha, StartedAt: time.Now()})
	if _, err := eng.AddFinding(ctx, store.Finding{NodeID: a, Title: "T", Severity: "low", Status: "verified",
		Evidence: []store.Evidence{{ExchangeID: xid, Quote: "alpha"}, {ExchangeID: xid, Quote: "gamma"}}}); err != nil {
		t.Fatal(err)
	}
	eng.AddUsage(ctx, 0, "m", 1000, 100, 0) // planner
	eng.AddUsage(ctx, a, "m", 2000, 500, 0) // intent a, 2 calls
	eng.AddUsage(ctx, a, "m", 3000, 500, 400)
	eng.AddUsage(ctx, b, "m", 20000, 2900, 0) // intent b, the expensive one

	var out bytes.Buffer
	if err := Write(ctx, &out, eng, blobs); err != nil {
		t.Fatal(err)
	}
	r := out.String()
	if strings.Count(r, "**Evidence: exchange") != 1 || !strings.Contains(r, "- quote: `alpha`") || !strings.Contains(r, "- quote: `gamma`") {
		t.Fatalf("evidence not grouped:\n%s", r)
	}
	for _, want := range []string{
		"## Token use",
		"| Planner |  | 1 | 1000 | 0 | 100 | 1100 | 4% |",
		"| #" + itoa(a) + " Map the app | open | 2 | 5000 | 400 | 1000 | 3000 | 20% |",
		"| #" + itoa(b) + " Read the bundle | open | 1 | 20000 | 0 | 2900 | 22900 | 76% |",
		"| **Total** |  | 4 | 26000 | 400 | 4000 | 7500 | 100% |",
	} {
		if !strings.Contains(r, want) {
			t.Fatalf("missing %q in:\n%s", want, r[strings.Index(r, "## Token use"):])
		}
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }
