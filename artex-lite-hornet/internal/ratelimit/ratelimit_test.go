package ratelimit

import (
	"context"
	"testing"
	"time"
)

func TestBurstThenPace(t *testing.T) {
	l := New(20, 5) // 20/s after a burst of 5
	ctx := context.Background()
	start := time.Now()
	for i := 0; i < 5; i++ {
		l.Wait(ctx, "a")
	}
	if time.Since(start) > 50*time.Millisecond {
		t.Fatal("burst was paced")
	}
	for i := 0; i < 4; i++ { // 4 more at 20/s: about 200ms
		l.Wait(ctx, "A") // host names are case-insensitive
	}
	if d := time.Since(start); d < 150*time.Millisecond {
		t.Fatalf("4 requests past the burst took %v, want about 200ms", d)
	}
	other := time.Now()
	l.Wait(ctx, "b") // another host has its own bucket
	if time.Since(other) > 20*time.Millisecond {
		t.Fatal("a fresh host was paced")
	}
}

func TestNilAndCancel(t *testing.T) {
	var l *PerHost
	if err := l.Wait(context.Background(), "x"); err != nil {
		t.Fatal(err)
	}
	if New(0, 5) != nil {
		t.Fatal("rps 0 should mean no limiter")
	}
	l = New(0.1, 1)
	l.Wait(context.Background(), "x")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := l.Wait(ctx, "x"); err == nil {
		t.Fatal("wait did not stop on cancel")
	}
}
