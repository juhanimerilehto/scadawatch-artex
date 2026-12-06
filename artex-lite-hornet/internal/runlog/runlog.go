// Package runlog keeps the run log in the workspace (.artex-lite/run.log), so
// the read-only UI and later reviews can see what a run did.
package runlog

import (
	"bufio"
	"bytes"
	"os"
	"strings"
	"sync"
	"time"
)

// Writer appends timestamped lines to the log file.
type Writer struct {
	mu      sync.Mutex
	f       *os.File
	partial []byte
	now     func() time.Time
}

// Open opens path for appending, creating it if needed.
func Open(path string) (*Writer, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	return &Writer{f: f, now: time.Now}, nil
}

// Write stamps every complete line with the local time.
func (w *Writer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	data := append(w.partial, p...)
	for {
		i := bytes.IndexByte(data, '\n')
		if i < 0 {
			break
		}
		line := strings.TrimRight(string(data[:i]), "\r")
		data = data[i+1:]
		if strings.TrimSpace(line) == "" {
			continue
		}
		if _, err := w.f.WriteString(w.now().Format("2006-01-02 15:04:05") + "  " + line + "\n"); err != nil {
			return 0, err
		}
	}
	w.partial = append([]byte(nil), data...)
	return len(p), nil
}

// Close flushes a trailing partial line and closes the file.
func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(bytes.TrimSpace(w.partial)) > 0 {
		w.f.WriteString(w.now().Format("2006-01-02 15:04:05") + "  " + string(w.partial) + "\n")
	}
	return w.f.Close()
}

// Tail returns the last n lines of the log at path (nil if it does not exist).
func Tail(path string, n int) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var lines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		lines = append(lines, sc.Text())
		if len(lines) > n {
			lines = lines[1:]
		}
	}
	return lines
}
