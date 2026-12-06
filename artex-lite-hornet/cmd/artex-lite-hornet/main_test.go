package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/juhanimerilehto/artex-lite-hornet/internal/guard"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/ui"
)

func runCLI(t *testing.T, args ...string) (int, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := run(args, &out, &errOut)
	return code, out.String() + errOut.String()
}

func TestInitScopeCheckDoctor(t *testing.T) {
	dir := t.TempDir()
	if code, out := runCLI(t, "init", "-dir", dir, "-name", "juice", "-mode", "lab"); code != 0 {
		t.Fatalf("init: %d %s", code, out)
	}
	if code, out := runCLI(t, "init", "-dir", dir); code == 0 || !strings.Contains(out, "already exists") {
		t.Fatalf("second init should refuse: %d %s", code, out)
	}
	cfg := filepath.Join(dir, "artex-lite.toml")

	// An empty scope refuses to check anything.
	if code, out := runCLI(t, "scope", "check", "-config", cfg, "127.0.0.1"); code == 0 || !strings.Contains(out, "no include rules") {
		t.Fatalf("empty scope: %d %s", code, out)
	}

	raw, _ := os.ReadFile(cfg)
	raw = bytes.Replace(raw, []byte("include = []"), []byte(`include = ["127.0.0.0/8"]`), 1)
	if err := os.WriteFile(cfg, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	code, out := runCLI(t, "scope", "check", "-config", cfg, "127.0.0.1:3000", "10.0.0.1")
	if code != exitDenied || !strings.Contains(out, "ALLOW 127.0.0.1:3000") || !strings.Contains(out, "DENY  10.0.0.1") {
		t.Fatalf("scope check: %d\n%s", code, out)
	}

	code, out = runCLI(t, "doctor", "-config", cfg)
	if code != 0 || !strings.Contains(out, "engagement juice (mode lab)") || !strings.Contains(out, "schema v2") {
		t.Fatalf("doctor: %d\n%s", code, out)
	}
}

func TestConfigRejectsUnknownKeys(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "artex-lite.toml")
	os.WriteFile(cfg, []byte("[engagement]\nname = \"x\"\n[scope]\ninclude = [\"example.com\"]\nallow_everything = true\n"), 0o644)
	if code, out := runCLI(t, "scope", "check", "-config", cfg, "example.com"); code == 0 || !strings.Contains(out, "unknown keys") {
		t.Fatalf("unknown key accepted: %d %s", code, out)
	}
}

func TestApproverTerminalOrUI(t *testing.T) {
	pr, pw := io.Pipe()
	defer pw.Close()
	var out bytes.Buffer
	broker := ui.NewBroker(nil)
	a := newTerminalApprover(pr, &out, broker)
	ctx := context.Background()
	act := guard.Action{Class: guard.Exec, Key: "run_command nmap", Summary: "run nmap 127.0.0.1"}

	// A stray line typed before any question must not answer it.
	pw.Write([]byte("y\n"))
	time.Sleep(50 * time.Millisecond)

	got := make(chan guard.Answer, 1)
	go func() { got <- a.Approve(ctx, 3, "run_command", act) }()
	var pending []ui.Request
	for i := 0; i < 100 && len(pending) == 0; i++ {
		time.Sleep(10 * time.Millisecond)
		pending = broker.Pending()
	}
	if len(pending) != 1 || pending[0].Class != "exec" {
		t.Fatalf("pending = %+v", pending)
	}
	select {
	case ans := <-got:
		t.Fatalf("answered %v by a stale line", ans)
	case <-time.After(100 * time.Millisecond):
	}
	broker.Answer(pending[0].ID, guard.Always)
	if ans := <-got; ans != guard.Always {
		t.Fatalf("UI answer = %v", ans)
	}
	if len(broker.Pending()) != 0 {
		t.Fatal("answered request still pending")
	}

	// The terminal still works, and a plan cannot be approved "always".
	go func() { got <- a.Approve(ctx, 0, "plan", guard.Action{Summary: "start"}) }()
	time.Sleep(50 * time.Millisecond)
	pw.Write([]byte("a\n"))
	if ans := <-got; ans != guard.Yes {
		t.Fatalf("plan answer = %v, want Yes", ans)
	}
}
