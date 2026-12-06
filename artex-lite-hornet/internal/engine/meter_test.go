package engine

import (
	"context"
	"errors"
	"io"
	"iter"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
)

func TestMeterNormalizesCacheReads(t *testing.T) {
	var got []llm.Usage
	m := &meter{cacheSeparate: true, onCall: func(u llm.Usage) { got = append(got, u) }}
	m.record(llm.Usage{InputTokens: 100, OutputTokens: 10, CacheReadTokens: 900}, "end_turn")
	if len(got) != 1 || got[0].InputTokens != 1000 || got[0].CacheReadTokens != 900 || m.used != 1010 {
		t.Fatalf("anthropic-style usage = %+v, used %d; want input 1000 (cache counted), used 1010", got, m.used)
	}
	o := &meter{onCall: func(u llm.Usage) { got = append(got, u) }}
	o.record(llm.Usage{InputTokens: 1000, OutputTokens: 10, CacheReadTokens: 900}, "end_turn")
	if got[1].InputTokens != 1000 || o.used != 1010 {
		t.Fatalf("openai-style usage = %+v, used %d; input already includes the cache", got[1], o.used)
	}
	o.record(llm.Usage{}, "") // no usage reported: nothing stored
	if len(got) != 2 {
		t.Fatal("an empty usage must not be stored")
	}
}

// flaky streams a reply that is cut off mid-way the first `fails` times.
type flaky struct {
	fails, calls int
	err          error
}

func (f *flaky) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		f.calls++
		if !yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 100}}, nil) {
			return
		}
		if f.calls <= f.fails {
			yield(llm.StreamEvent{Type: llm.SETextDelta}, nil)
			yield(llm.StreamEvent{}, f.err)
			return
		}
		_ = yield(llm.StreamEvent{Type: llm.SETextDelta}, nil) &&
			yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn", Usage: llm.Usage{OutputTokens: 10}}, nil)
	}
}

func (f *flaky) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, nil
}

func TestMeterRetriesDroppedStream(t *testing.T) {
	old := retryDelays
	retryDelays = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond}
	defer func() { retryDelays = old }()
	drop := errors.New("read tcp 10.0.0.1:1->47.0.0.1:443: wsarecv: An existing connection was forcibly closed by the remote host.")

	var calls []llm.Usage
	var retries int
	p := &flaky{fails: 2, err: drop}
	m := &meter{inner: p, onCall: func(u llm.Usage) { calls = append(calls, u) }, onRetry: func(int, error) { retries++ }}
	var got []llm.StreamEvent
	for ev, err := range m.Stream(context.Background(), llm.CompletionRequest{}) {
		if err != nil {
			t.Fatalf("error reached the agent: %v", err)
		}
		got = append(got, ev)
	}
	if p.calls != 3 || retries != 2 || len(got) != 3 || m.LastStop() != "end_turn" {
		t.Fatalf("calls %d, retries %d, events %d (%+v), stop %q", p.calls, retries, len(got), got, m.LastStop())
	}
	if len(calls) != 3 || m.used != 310 {
		t.Fatalf("usage: %d records, %d tokens; every attempt is billed and recorded", len(calls), m.used)
	}

	// Still failing after every retry: the error is passed on, once.
	p = &flaky{fails: 10, err: drop}
	m = &meter{inner: p}
	var errs int
	for _, err := range m.Stream(context.Background(), llm.CompletionRequest{}) {
		if err != nil {
			errs++
		}
	}
	if p.calls != 1+len(retryDelays) || errs != 1 {
		t.Fatalf("calls %d, errors %d", p.calls, errs)
	}

	// A non-transient error is not retried.
	p = &flaky{fails: 10, err: errors.New("openai: status 400: bad request")}
	m = &meter{inner: p}
	for range m.Stream(context.Background(), llm.CompletionRequest{}) {
	}
	if p.calls != 1 {
		t.Fatalf("a 400 was retried %d times", p.calls-1)
	}
}

func TestTransient(t *testing.T) {
	for _, e := range []error{io.ErrUnexpectedEOF, errors.New("model_error: read: connection reset by peer"), errors.New("openai: status 503: overloaded")} {
		if !transient(e) {
			t.Errorf("%v should be transient", e)
		}
	}
	for _, e := range []error{context.Canceled, ErrBudget, ErrIntentBudget, errors.New("openai: status 401: bad key")} {
		if transient(e) {
			t.Errorf("%v must not be retried", e)
		}
	}
}
