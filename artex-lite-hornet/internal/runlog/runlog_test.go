package runlog

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWriteAndTail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "run.log")
	w, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	w.now = func() time.Time { return time.Date(2026, 12, 3, 14, 0, 0, 0, time.Local) }
	fmt.Fprint(w, "[planner] intent #3: map\r\n[worker #3] GET / ")
	fmt.Fprint(w, "-> 200\n\n")
	fmt.Fprint(w, "unterminated")
	w.Close()
	got := Tail(path, 10)
	want := []string{
		"2026-12-03 14:00:00  [planner] intent #3: map",
		"2026-12-03 14:00:00  [worker #3] GET / -> 200",
		"2026-12-03 14:00:00  unterminated",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("tail =\n%s", strings.Join(got, "\n"))
	}
	if last := Tail(path, 1); len(last) != 1 || !strings.HasSuffix(last[0], "unterminated") {
		t.Fatalf("tail 1 = %q", last)
	}
	if Tail(filepath.Join(t.TempDir(), "missing"), 5) != nil {
		t.Fatal("missing file should give nil")
	}
}
