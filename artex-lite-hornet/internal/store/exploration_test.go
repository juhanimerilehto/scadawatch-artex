package store

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func setup(t *testing.T) (*Store, *Engagement, *clock) {
	t.Helper()
	ctx := context.Background()
	s, err := Open(ctx, filepath.Join(t.TempDir(), "ws.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	c := &clock{t: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
	s.Now = c.now
	e, err := s.CreateEngagement(ctx, "lab", ModeLab, "find one verified issue", []string{"127.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return s, e, c
}

func addIntent(t *testing.T, e *Engagement, prio int) int64 {
	t.Helper()
	id, err := e.AddNode(context.Background(), NewNode{Kind: "intent", Priority: prio, Payload: map[string]string{"text": "probe"}})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestReopenKeepsSchema(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "ws.db")
	s, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateEngagement(ctx, "x", ModeEngagement, "", []string{"example.com"}, nil); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err = Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if v, _ := s.Version(ctx); v != SchemaVersion {
		t.Fatalf("version = %d", v)
	}
	if _, err := s.OpenEngagement(ctx, "x"); err != nil {
		t.Fatalf("engagement lost on reopen: %v", err)
	}
}

func TestStateMachineEnforcedByDatabase(t *testing.T) {
	_, e, _ := setup(t)
	ctx := context.Background()
	if _, err := e.AddNode(ctx, NewNode{Kind: "fact", State: "running"}); err == nil {
		t.Fatal("fact in state 'running' was accepted")
	}
	if _, err := e.AddNode(ctx, NewNode{Kind: "intent", State: "running"}); err == nil {
		t.Fatal("running intent without a claim token was accepted")
	}
	if _, err := e.AddNode(ctx, NewNode{Kind: "bogus"}); err == nil {
		t.Fatal("unknown kind was accepted")
	}
}

func TestClaimOrderAndExclusivity(t *testing.T) {
	_, e, _ := setup(t)
	ctx := context.Background()
	low := addIntent(t, e, 1)
	high := addIntent(t, e, 5)

	id, tok, err := e.ClaimNextIntent(ctx, "w1")
	if err != nil || id != high || tok == "" {
		t.Fatalf("first claim = %d %q %v, want the high-priority intent %d", id, tok, err, high)
	}
	if tok2, _ := e.ClaimIntent(ctx, high, "w2"); tok2 != "" {
		t.Fatal("a running intent was claimed twice")
	}
	id, _, _ = e.ClaimNextIntent(ctx, "w2")
	if id != low {
		t.Fatalf("second claim = %d, want %d", id, low)
	}
	id, _, _ = e.ClaimNextIntent(ctx, "w3")
	if id != 0 {
		t.Fatalf("claimed %d from an empty frontier", id)
	}
}

func TestNotBeforeDelaysClaim(t *testing.T) {
	_, e, c := setup(t)
	ctx := context.Background()
	id, err := e.AddNode(ctx, NewNode{Kind: "intent", NotBefore: c.now().Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	if got, _, _ := e.ClaimNextIntent(ctx, "w"); got != 0 {
		t.Fatal("delayed intent claimed early")
	}
	c.add(time.Minute)
	if got, _, _ := e.ClaimNextIntent(ctx, "w"); got != id {
		t.Fatalf("claim after delay = %d, want %d", got, id)
	}
}

func TestSettleIsFencedByToken(t *testing.T) {
	_, e, c := setup(t)
	ctx := context.Background()
	id := addIntent(t, e, 0)
	_, tok, _ := e.ClaimNextIntent(ctx, "w1")

	if err := e.Heartbeat(ctx, id, "wrong"); !errors.Is(err, ErrClaimLost) {
		t.Fatalf("heartbeat with a wrong token: %v", err)
	}
	if err := e.Settle(ctx, id, tok, "open", ""); err == nil {
		t.Fatal("settled into a non-terminal state")
	}

	// The lease expires; another worker takes the intent over.
	c.add(IntentClaimTTL + time.Second)
	if n, err := e.ReclaimExpired(ctx, IntentClaimTTL); err != nil || n != 1 {
		t.Fatalf("reclaim = %d %v", n, err)
	}
	_, tok2, _ := e.ClaimNextIntent(ctx, "w2")

	// The first worker's late result must not land.
	if err := e.Settle(ctx, id, tok, "done", ""); !errors.Is(err, ErrClaimLost) {
		t.Fatalf("stale settle: %v, want ErrClaimLost", err)
	}
	if err := e.Settle(ctx, id, tok2, "blocked", "login required"); err != nil {
		t.Fatalf("current settle: %v", err)
	}
	n, _ := e.Node(ctx, id)
	if n.State != "blocked" || n.BlockedReason != "login required" || n.CompletedAt.IsZero() {
		t.Fatalf("node after settle = %+v", n)
	}
	if err := e.Settle(ctx, id, tok2, "done", ""); !errors.Is(err, ErrClaimLost) {
		t.Fatalf("second settle: %v, want ErrClaimLost", err)
	}
}

func TestHeartbeatKeepsLease(t *testing.T) {
	_, e, c := setup(t)
	ctx := context.Background()
	id := addIntent(t, e, 0)
	_, tok, _ := e.ClaimNextIntent(ctx, "w1")
	for i := 0; i < 10; i++ {
		c.add(IntentClaimHeartbeatInterval)
		if err := e.Heartbeat(ctx, id, tok); err != nil {
			t.Fatal(err)
		}
		if n, _ := e.ReclaimExpired(ctx, IntentClaimTTL); n != 0 {
			t.Fatal("a heartbeating claim was reclaimed")
		}
	}
}

func TestConcurrentWorkersClaimEachIntentOnce(t *testing.T) {
	_, e, _ := setup(t)
	ctx := context.Background()
	const intents, workers = 60, 8
	for i := 0; i < intents; i++ {
		addIntent(t, e, i%3)
	}
	var mu sync.Mutex
	seen := map[int64]int{}
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				id, tok, err := e.ClaimNextIntent(ctx, "w")
				if err != nil {
					t.Error(err)
					return
				}
				if id == 0 {
					return
				}
				mu.Lock()
				seen[id]++
				mu.Unlock()
				if err := e.Settle(ctx, id, tok, "done", ""); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	wg.Wait()
	if len(seen) != intents {
		t.Fatalf("claimed %d distinct intents, want %d", len(seen), intents)
	}
	for id, n := range seen {
		if n != 1 {
			t.Fatalf("intent %d claimed %d times", id, n)
		}
	}
}

func TestGraphStaysInsideEngagement(t *testing.T) {
	s, e, _ := setup(t)
	ctx := context.Background()
	other, err := s.CreateEngagement(ctx, "other", ModeEngagement, "", []string{"example.com"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	mine := addIntent(t, e, 0)
	theirs := addIntent(t, other, 0)

	if err := e.AddEdge(ctx, mine, theirs, "spawns"); err == nil {
		t.Fatal("edge across engagements accepted")
	}
	var edges int
	s.db.QueryRow(`SELECT count(*) FROM edge`).Scan(&edges)
	if edges != 0 {
		t.Fatal("edge created across engagements")
	}
	if err := e.AddEdge(ctx, mine, mine, "spawns"); err == nil {
		t.Fatal("self edge accepted")
	}
	asset, err := other.UpsertAsset(ctx, "subdomain", "app.example.com", 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Anchor(ctx, mine, asset); err == nil {
		t.Fatal("anchor to another engagement's asset accepted")
	}
	own, _ := e.UpsertAsset(ctx, "ip", "127.0.0.1", 0)
	for i := 0; i < 2; i++ { // second call is an idempotent no-op
		if err := e.Anchor(ctx, mine, own); err != nil {
			t.Fatalf("anchor #%d: %v", i+1, err)
		}
	}
	if ids, _ := e.Anchors(ctx, mine); len(ids) != 1 || ids[0] != own {
		t.Fatalf("anchors = %v, want [%d]", ids, own)
	}
	if tok, _ := e.ClaimIntent(ctx, theirs, "w"); tok != "" {
		t.Fatal("claimed another engagement's intent")
	}
	again, _ := other.UpsertAsset(ctx, "subdomain", "app.example.com", 0)
	if again != asset {
		t.Fatalf("upsert created a duplicate asset: %d vs %d", again, asset)
	}
}
