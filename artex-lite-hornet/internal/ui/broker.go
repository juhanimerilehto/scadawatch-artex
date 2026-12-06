package ui

import (
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/juhanimerilehto/artex-lite-hornet/internal/guard"
)

// Kind is what a pending request asks of the operator.
type Kind string

const (
	KindApprove Kind = "approve" // allow a tool call or the first plan
	KindHandoff Kind = "handoff" // act in the browser window, then continue
)

// Request is one question waiting for the operator.
type Request struct {
	ID      int64
	Kind    Kind
	NodeID  int64
	Tool    string
	Summary string
	Key     string
	Class   string
	Created time.Time

	answer chan guard.Answer
}

// C delivers the operator's answer from the UI.
func (r *Request) C() <-chan guard.Answer { return r.answer }

// Lines splits Summary into display lines (the plan lists one intent per line).
func (r Request) Lines() []string { return strings.Split(r.Summary, "\n") }

// Broker holds the questions waiting for the operator, so the UI can show and
// answer them while the terminal can answer them too.
type Broker struct {
	mu      sync.Mutex
	next    int64
	pending map[int64]*Request
	changed func()
}

// NewBroker returns a Broker; changed is called whenever the set changes.
func NewBroker(changed func()) *Broker {
	if changed == nil {
		changed = func() {}
	}
	return &Broker{pending: map[int64]*Request{}, changed: changed}
}

// Open registers r and returns it with its answer channel.
func (b *Broker) Open(r Request) *Request {
	b.mu.Lock()
	b.next++
	r.ID, r.Created, r.answer = b.next, time.Now(), make(chan guard.Answer, 1)
	p := &r
	b.pending[r.ID] = p
	b.mu.Unlock()
	b.changed()
	return p
}

// Close removes a request once it has been answered either way.
func (b *Broker) Close(id int64) {
	b.mu.Lock()
	_, ok := b.pending[id]
	delete(b.pending, id)
	b.mu.Unlock()
	if ok {
		b.changed()
	}
}

// Answer delivers a UI answer. It reports false for unknown or already
// answered requests.
func (b *Broker) Answer(id int64, a guard.Answer) bool {
	b.mu.Lock()
	r, ok := b.pending[id]
	b.mu.Unlock()
	if !ok {
		return false
	}
	select {
	case r.answer <- a:
		return true
	default:
		return false
	}
}

// Pending returns the open requests, oldest first.
func (b *Broker) Pending() []Request {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]Request, 0, len(b.pending))
	for _, r := range b.pending {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Hub fans out "something changed" to live pages.
type Hub struct {
	mu   sync.Mutex
	subs map[chan struct{}]bool
}

// NewHub returns an empty Hub.
func NewHub() *Hub { return &Hub{subs: map[chan struct{}]bool{}} }

// Notify wakes every subscriber without blocking.
func (h *Hub) Notify() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for c := range h.subs {
		select {
		case c <- struct{}{}:
		default:
		}
	}
}

func (h *Hub) subscribe() chan struct{} {
	c := make(chan struct{}, 1)
	h.mu.Lock()
	h.subs[c] = true
	h.mu.Unlock()
	return c
}

func (h *Hub) unsubscribe(c chan struct{}) {
	h.mu.Lock()
	delete(h.subs, c)
	h.mu.Unlock()
}

// LogBuffer keeps the last lines of the run log for the UI. It is an
// io.Writer, meant to be teed with the terminal.
type LogBuffer struct {
	mu      sync.Mutex
	lines   []string
	partial string
	max     int
	hub     *Hub
}

// NewLogBuffer keeps up to max lines and notifies hub on every write.
func NewLogBuffer(max int, hub *Hub) *LogBuffer { return &LogBuffer{max: max, hub: hub} }

func (l *LogBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	text := l.partial + string(p)
	parts := strings.Split(text, "\n")
	l.partial = parts[len(parts)-1]
	for _, line := range parts[:len(parts)-1] {
		if strings.TrimSpace(line) != "" {
			l.lines = append(l.lines, line)
		}
	}
	if len(l.lines) > l.max {
		l.lines = l.lines[len(l.lines)-l.max:]
	}
	l.mu.Unlock()
	if l.hub != nil {
		l.hub.Notify()
	}
	return len(p), nil
}

// Load replaces the buffer with lines, such as the saved run log.
func (l *LogBuffer) Load(lines []string) {
	l.mu.Lock()
	l.lines = append([]string(nil), lines...)
	if len(l.lines) > l.max {
		l.lines = l.lines[len(l.lines)-l.max:]
	}
	l.mu.Unlock()
}

// Tail returns the last n lines.
func (l *LogBuffer) Tail(n int) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if n > len(l.lines) {
		n = len(l.lines)
	}
	return append([]string(nil), l.lines[len(l.lines)-n:]...)
}
