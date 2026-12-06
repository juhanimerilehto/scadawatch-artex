package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestAuditChainDetectsTampering(t *testing.T) {
	s, e, c := setup(t)
	ctx := context.Background()
	for i, tool := range []string{"http_request", "record_fact", "http_request"} {
		c.add(time.Second)
		_, err := e.AppendToolCall(ctx, ToolCall{Tool: tool, Input: json.RawMessage(`{"i":` + string(rune('0'+i)) + `}`),
			Decision: "allow", DecidedBy: "rule", StartedAt: c.now(), FinishedAt: c.now()})
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := e.VerifyAuditChain(ctx); err != nil {
		t.Fatalf("fresh chain: %v", err)
	}
	if _, err := s.db.Exec(`UPDATE tool_call SET decision = 'deny' WHERE id = 2`); err != nil {
		t.Fatal(err)
	}
	if err := e.VerifyAuditChain(ctx); err == nil || !strings.Contains(err.Error(), "tool_call 2") {
		t.Fatalf("edited row not detected: %v", err)
	}
	s.db.Exec(`UPDATE tool_call SET decision = 'allow' WHERE id = 2`)
	s.db.Exec(`DELETE FROM tool_call WHERE id = 2`)
	if err := e.VerifyAuditChain(ctx); err == nil || !strings.Contains(err.Error(), "tool_call 3") {
		t.Fatalf("deleted row not detected: %v", err)
	}
}

func TestFindingsWithEvidence(t *testing.T) {
	_, e, c := setup(t)
	ctx := context.Background()
	xid, err := e.RecordExchange(ctx, Exchange{Source: "http", Method: "GET", URL: "http://127.0.0.1/", Host: "127.0.0.1",
		Status: 200, RespHeaders: map[string][]string{"Server": {"test"}}, StartedAt: c.now()})
	if err != nil {
		t.Fatal(err)
	}
	f := Finding{Title: "Server banner disclosed", Severity: "low", Status: "verified", Fingerprint: "fp1",
		Evidence: []Evidence{{ExchangeID: xid, Quote: "Server: test"}, {ExchangeID: 9999, Quote: "ignored"}}}
	id, err := e.AddFinding(ctx, f)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := e.AddFinding(ctx, f); !errors.Is(err, ErrDuplicateFinding) || again != id {
		t.Fatalf("duplicate = %d %v", again, err)
	}
	high := f
	high.Title, high.Severity, high.Fingerprint, high.Evidence = "SQL error", "high", "fp2", nil
	e.AddFinding(ctx, high)

	got, err := e.Findings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Severity != "high" {
		t.Fatalf("findings not ordered by severity: %+v", got)
	}
	if ev := got[1].Evidence; len(ev) != 1 || ev[0].ExchangeID != xid {
		t.Fatalf("evidence = %+v, want only the real exchange", ev)
	}
	x, err := e.Exchange(ctx, xid)
	if err != nil || x.RespHeaders["Server"][0] != "test" || x.Status != 200 {
		t.Fatalf("exchange round trip: %+v %v", x, err)
	}
}

func TestUsageTotals(t *testing.T) {
	_, e, _ := setup(t)
	ctx := context.Background()
	e.AddUsage(ctx, 0, "m", 100, 20, 0)
	e.AddUsage(ctx, 0, "m", 5, 5, 0)
	if n, _ := e.TotalTokens(ctx); n != 130 {
		t.Fatalf("total = %d", n)
	}
}
