// SPDX-License-Identifier: MIT

package scanner

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// blockingFailureLogger blocks every entry of a callback failure until
// release is closed.
type blockingFailureLogger struct {
	entered chan struct{}
	once    sync.Once
	release chan struct{}
}

func (l *blockingFailureLogger) Debugf(string, ...any) {}
func (l *blockingFailureLogger) Infof(string, ...any)  {}
func (l *blockingFailureLogger) Warnf(string, ...any)  {}
func (l *blockingFailureLogger) Errorf(f string, a ...any) {
	if strings.Contains(fmt.Sprintf(f, a...), "did not return normally") {
		l.once.Do(func() { close(l.entered) })
		<-l.release
	}
}

// TestLogDropsCounted (logging: drop and count, observable): the failure
// entries of OnInput that the scanner's log lane does not write, because
// the logger blocks and Shutdown closes the lane, are counted in
// Scanner.DroppedLogEntries.
func TestLogDropsCounted(t *testing.T) {
	a := startAdapter(t, "127.0.0.1:0")
	l := &blockingFailureLogger{entered: make(chan struct{}), release: make(chan struct{})}
	var free sync.Once
	t.Cleanup(func() { free.Do(func() { close(l.release) }) })
	s := newScanner(t, dial(t, a.addr), WithCloseTimeout(100*time.Millisecond), WithLogger(l))
	var calls atomic.Int32
	cfg := owner(5 * time.Millisecond)
	cfg.OnInput = func([]byte, bool, uint64) {
		calls.Add(1)
		panic("OnInput fails")
	}
	if _, err := s.Open(ctxT(t), cfg); err != nil {
		t.Fatal(err)
	}
	select {
	case <-l.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("no failure entry written")
	}
	// Each OnInput call after the one whose entry blocks the logger queues
	// its entry.
	for i := 0; calls.Load() < 4; i++ {
		if i > 3000 {
			t.Fatalf("only %d OnInput calls", calls.Load())
		}
		d := make([]byte, ioSize)
		d[0] = byte(i + 1)
		_ = a.in.SetData(d)
		time.Sleep(time.Millisecond)
	}
	if n := s.DroppedLogEntries(); n != 0 {
		t.Fatalf("DroppedLogEntries %d before Shutdown", n)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_ = s.Shutdown(ctx)
	if n := s.DroppedLogEntries(); n == 0 || n != s.logLane.Dropped() {
		t.Fatalf("DroppedLogEntries %d, the log lane dropped %d (OnInput called %d times)", n, s.logLane.Dropped(), calls.Load())
	}
}
