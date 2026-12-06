package engine

import (
	"context"
	"errors"
	"io"
	"iter"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Autumn-27/norma/llm"
)

// ErrBudget stops a session when the engagement's token budget is spent.
var ErrBudget = errors.New("token budget reached")

// ErrIntentBudget stops one worker session at the per-intent token cap; the
// run goes on with the next intent.
var ErrIntentBudget = errors.New("intent token cap reached")

// meter wraps the provider for one session. It enforces the token budget
// before every model call (so a long task stops mid-way instead of finishing
// far over budget) and remembers why the last reply ended.
type meter struct {
	inner llm.Provider
	base  int // tokens spent before this session
	limit int // engagement budget; 0: no limit
	cap   int // this session's own cap; 0: no cap
	// cacheSeparate: the provider reports cache reads outside input_tokens
	// (Anthropic); they are added so input means the same for every provider.
	cacheSeparate bool
	onCall        func(llm.Usage) // persists each call's usage
	onRetry       func(attempt int, err error)

	mu       sync.Mutex
	used     int
	lastStop string
}

// check returns ErrBudget or ErrIntentBudget once a limit is reached.
func (m *meter) check() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch {
	case m.limit > 0 && m.base+m.used >= m.limit:
		return ErrBudget
	case m.cap > 0 && m.used >= m.cap:
		return ErrIntentBudget
	}
	return nil
}

func (m *meter) record(u llm.Usage, stop string) {
	if m.cacheSeparate {
		u.InputTokens += u.CacheReadTokens + u.CacheWriteTokens
	}
	m.mu.Lock()
	m.used += u.InputTokens + u.OutputTokens
	m.lastStop = stop
	m.mu.Unlock()
	if m.onCall != nil && u.InputTokens+u.OutputTokens > 0 {
		m.onCall(u)
	}
}

// LastStop is the stop reason of the latest model reply ("end_turn",
// "tool_use", "max_tokens", "refusal", ...).
func (m *meter) LastStop() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastStop
}

// retryDelays is the wait before each re-sent model call after the
// connection dropped mid-reply. The provider already retries failures before
// the reply starts; these cover a stream cut off part-way.
var retryDelays = []time.Duration{2 * time.Second, 5 * time.Second, 15 * time.Second}

// Stream buffers each reply and hands it on only when it is complete, so a
// reply cut off by a dropped connection can be re-sent without the agent ever
// seeing half of it. Every attempt's usage is recorded: a dropped reply is
// still billed.
func (m *meter) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		for attempt := 0; ; attempt++ {
			if err := m.check(); err != nil {
				yield(llm.StreamEvent{}, err)
				return
			}
			var (
				buf     []llm.StreamEvent
				u       llm.Usage
				stop    string
				callErr error
			)
			for ev, err := range m.inner.Stream(ctx, req) {
				if err != nil {
					callErr = err
					break
				}
				switch ev.Type {
				case llm.SEMessageStart:
					u.Add(ev.Usage)
				case llm.SEMessageDelta:
					u.MergeEcho(ev.Usage)
					if ev.StopReason != "" {
						stop = ev.StopReason
					}
				}
				buf = append(buf, ev)
			}
			m.record(u, stop)
			if callErr != nil && attempt < len(retryDelays) && ctx.Err() == nil && transient(callErr) {
				if m.onRetry != nil {
					m.onRetry(attempt+1, callErr)
				}
				if !sleepCtx(ctx, retryDelays[attempt]) {
					yield(llm.StreamEvent{}, ctx.Err())
					return
				}
				continue
			}
			for _, ev := range buf {
				if !yield(ev, nil) {
					return
				}
			}
			if callErr != nil {
				yield(llm.StreamEvent{}, callErr)
			}
			return
		}
	}
}

func (m *meter) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	for attempt := 0; ; attempt++ {
		if err := m.check(); err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		msg, stop, u, err := m.inner.Complete(ctx, req)
		m.record(u, stop)
		if err != nil && attempt < len(retryDelays) && ctx.Err() == nil && transient(err) {
			if m.onRetry != nil {
				m.onRetry(attempt+1, err)
			}
			if !sleepCtx(ctx, retryDelays[attempt]) {
				return llm.Message{}, "", llm.Usage{}, ctx.Err()
			}
			continue
		}
		return msg, stop, u, err
	}
}

// transient reports whether a model call failed for a reason worth retrying:
// a dropped or timed-out connection, or an overloaded provider.
func transient(err error) bool {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, ErrBudget) || errors.Is(err, ErrIntentBudget) {
		return false
	}
	var ne net.Error
	if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.ECONNABORTED) || errors.Is(err, syscall.EPIPE) || errors.As(err, &ne) {
		return true
	}
	s := strings.ToLower(err.Error())
	for _, frag := range []string{
		"connection reset", "forcibly closed", "broken pipe", "unexpected eof", "i/o timeout",
		"connection refused", "goaway", "stream error", "tls handshake timeout",
		"status 408", "status 429", "status 500", "status 502", "status 503", "status 504",
	} {
		if strings.Contains(s, frag) {
			return true
		}
	}
	return false
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}
