// SPDX-License-Identifier: MIT

package implicit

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

// TestEndpointLogDropsCounted (logging: drop and count, observable): the
// failure entries of OnData that the endpoint's log lane does not write,
// because the logger blocks and Shutdown closes the lane, are counted in
// EndpointStats.DroppedLogEntries.
func TestEndpointLogDropsCounted(t *testing.T) {
	l := &blockingFailureLogger{entered: make(chan struct{}), release: make(chan struct{})}
	var free sync.Once
	t.Cleanup(func() { free.Do(func() { close(l.release) }) })
	e := listen(t, WithLogger(l), WithCloseTimeout(100*time.Millisecond))
	var calls atomic.Int32
	open(t, e, Config{Class: 1, ConsumedID: 0x71, ConsumeFormat: FormatModeless, ConsumeSize: 1,
		OnData: func([]byte, bool, uint64) {
			calls.Add(1)
			panic("OnData fails")
		}})
	p := newPeer(t, e.LocalAddr())
	for i := 1; calls.Load() < 4; i++ {
		if i > 3000 {
			t.Fatalf("only %d OnData calls", calls.Load())
		}
		p.send(0x71, uint32(i), AppendPayload(nil, 1, FormatModeless, Payload{SeqCount: uint16(i), Data: []byte{byte(i)}}))
		time.Sleep(time.Millisecond)
	}
	select {
	case <-l.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("no failure entry written")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_ = e.Shutdown(ctx)
	if n := e.Stats().DroppedLogEntries; n == 0 || n != e.logLane.Dropped() {
		t.Fatalf("EndpointStats.DroppedLogEntries %d, the log lane dropped %d (OnData called %d times)", n, e.logLane.Dropped(), calls.Load())
	}
}
