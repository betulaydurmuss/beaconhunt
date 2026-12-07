package tail

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

type collector struct {
	mu    sync.Mutex
	lines []string
}

func (c *collector) add(s string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lines = append(c.lines, s)
}

func (c *collector) waitFor(t *testing.T, n int) []string {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		c.mu.Lock()
		if len(c.lines) >= n {
			out := append([]string(nil), c.lines...)
			c.mu.Unlock()
			return out
		}
		c.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %d lines, have %v", n, c.lines)
	return nil
}

func appendFile(t *testing.T, path, s string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func start(t *testing.T, path string, opt Options) *collector {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	c := &collector{}
	done := make(chan error, 1)
	go func() { done <- Follow(ctx, path, opt, c.add) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("follow: %v", err)
		}
	})
	return c
}

func TestFollowAppendsAndPartialLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auth.log")
	if err := os.WriteFile(path, []byte("old line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := start(t, path, Options{Interval: 10 * time.Millisecond})
	time.Sleep(50 * time.Millisecond)
	appendFile(t, path, "one\ntw")
	time.Sleep(50 * time.Millisecond)
	appendFile(t, path, "o\r\n")
	got := c.waitFor(t, 2)
	if got[0] != "one" || got[1] != "two" {
		t.Fatalf("got %q", got)
	}
}

func TestFollowFromStart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auth.log")
	if err := os.WriteFile(path, []byte("a\nb\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := start(t, path, Options{Interval: 10 * time.Millisecond, FromStart: true})
	if got := c.waitFor(t, 2); got[0] != "a" || got[1] != "b" {
		t.Fatalf("got %q", got)
	}
}

func TestFollowTruncation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auth.log")
	if err := os.WriteFile(path, []byte("first line that is long\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := start(t, path, Options{Interval: 10 * time.Millisecond, FromStart: true})
	c.waitFor(t, 1)
	if err := os.WriteFile(path, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := c.waitFor(t, 2); got[1] != "x" {
		t.Fatalf("got %q", got)
	}
}

func TestFollowMissingFile(t *testing.T) {
	err := Follow(context.Background(), filepath.Join(t.TempDir(), "nope"), Options{}, func(string) {})
	if err == nil {
		t.Fatal("missing file must fail")
	}
}
