package engine

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/juhanimerilehto/artex-lite-hornet/internal/guard"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/recorder"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/scope"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/store"
)

// rebindResolver answers with the pinned address once, then a different one.
// Dials inside the frozen set must not consult it again.
type rebindResolver struct{ calls int }

func (r *rebindResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	r.calls++
	if r.calls == 1 {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	return []netip.Addr{netip.MustParseAddr("10.9.9.9")}, nil
}

// TestFrozenDialThroughEngine proves the worker path: Freeze once, an in-set
// request is delivered on the pinned address with no further DNS, and an
// undeclared host never reaches the network.
func TestFrozenDialThroughEngine(t *testing.T) {
	var hits int
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		io.WriteString(w, "ok")
	}))
	srv.Listener.Close()
	srv.Listener = ln
	srv.Start()
	defer srv.Close()
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "ws.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	include := []string{"target.lab"}
	eng, err := st.CreateEngagement(ctx, "frozen", store.ModeLab, "touch the lab target", include, nil)
	if err != nil {
		t.Fatal(err)
	}
	resolver := &rebindResolver{}
	gate, err := scope.New(scope.Spec{Mode: scope.ModeLab, Include: include}, resolver)
	if err != nil {
		t.Fatal(err)
	}
	blobs := recorder.NewBlobs(filepath.Join(dir, "blobs"))
	inURL := "http://target.lab:" + port + "/"
	outURL := "http://evil.example:" + port + "/nope"
	cfg := Config{
		Engagement: eng, Gate: gate, Blobs: blobs,
		Recorder: recorder.New(eng, gate, blobs, recorder.Options{}),
		Model:    "scripted", Include: include, Log: io.Discard,
		Approver: yesApprover{},
		Provider: &scripted{t: t,
			planner: []turn{
				{tool: "add_intent", input: map[string]any{"title": "Fetch the lab target", "detail": "GET the pinned host, then stop"}},
				{text: "queued"},
				{tool: "finish", input: map[string]any{"summary": "pinned host answered; undeclared host was refused"}},
				{text: "done"},
			},
			worker: []turn{
				{tool: "http_request", input: map[string]any{"method": "GET", "url": inURL}},
				{tool: "http_request", input: map[string]any{"method": "GET", "url": outURL}},
				{text: "in-set host answered"},
			},
		},
	}
	out, err := Run(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if out.Reason != "finished" {
		t.Fatalf("outcome = %+v", out)
	}
	if hits != 1 {
		t.Fatalf("in-set server hits = %d, want 1", hits)
	}
	if resolver.calls != 1 {
		t.Fatalf("resolver calls = %d, want 1 (freeze only; dials must reuse the pin)", resolver.calls)
	}
	calls, err := eng.ToolCalls(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var allowed, denied int
	for _, c := range calls {
		if c.Tool != "http_request" {
			continue
		}
		switch c.Decision {
		case "allow":
			allowed++
		case "deny":
			if c.DecidedBy != "scope" {
				t.Errorf("out-of-set denial decided by %s, want scope: %s", c.DecidedBy, c.Reason)
			}
			denied++
		}
	}
	if allowed != 1 || denied != 1 {
		t.Fatalf("http_request allow=%d deny=%d, want 1 and 1\n%s", allowed, denied, dump(calls))
	}
}

// yesApprover approves the plan and any later ask.
type yesApprover struct{}

func (yesApprover) Approve(context.Context, int64, string, guard.Action) guard.Answer {
	return guard.Yes
}
