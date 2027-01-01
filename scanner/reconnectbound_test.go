// SPDX-License-Identifier: MIT

package scanner

import (
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/encap"
)

// reopenHarness opens an owner connection whose first Forward_Open
// succeeds and whose later ones are answered by later, with Reconnect r.
// The timer and the clock are replaced: each wait ends at once and moves
// the clock by its length, so nothing sleeps.
func reopenHarness(t *testing.T, r Reconnect, later func(n int32) (ext uint16, refuse bool, reply func(cip.ForwardOpen) cip.ForwardOpenReply)) (*IO, *atomic.Int32) {
	t.Helper()
	var opens atomic.Int32
	var mu sync.Mutex
	var replyFn func(cip.ForwardOpen) cip.ForwardOpenReply
	f := newFakeTarget(t, func(fo cip.ForwardOpen) (cip.ForwardOpenReply, []encap.Item) {
		mu.Lock()
		rf := replyFn
		mu.Unlock()
		if rf != nil {
			return rf(fo), nil
		}
		return okReply(fo), nil
	})
	refuse := func(cip.ForwardOpen) (uint16, bool) {
		n := opens.Add(1)
		if n == 1 {
			return 0, false
		}
		ext, ok, rep := later(n)
		mu.Lock()
		replyFn = rep
		mu.Unlock()
		return ext, ok
	}
	f.refuse.Store(&refuse)
	s := newScanner(t, dial(t, f.ln.Addr().String()))
	var clock sync.Mutex
	now := time.Unix(0, 0)
	s.now = func() time.Time { clock.Lock(); defer clock.Unlock(); return now }
	s.after = func(d time.Duration) <-chan time.Time {
		clock.Lock()
		now = now.Add(d)
		clock.Unlock()
		ch := make(chan time.Time, 1)
		ch <- time.Time{}
		return ch
	}
	cfg := expiring(5 * time.Millisecond)
	cfg.Reconnect = &r
	io, err := s.Open(ctxT(t), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = io.Shutdown(ctxT(t)) })
	return io, &opens
}

func waitDone(t *testing.T, io *IO) {
	t.Helper()
	select {
	case <-io.Done():
	case <-time.After(10 * time.Second):
		t.Fatalf("the connection did not end; state %v, err %v", io.State(), io.Err())
	}
}

// inUse refuses every later Forward_Open as a target that still holds the
// connection: a failure worth repeating.
func inUse(int32) (uint16, bool, func(cip.ForwardOpen) cip.ForwardOpenReply) {
	return uint16(cip.ConnStatusInUse), true, nil
}

// TestReconnectMaxAttempts (RES-R01): with MaxAttempts n the reopening sends
// exactly n Forward_Opens, then ends the connection with the last failure.
func TestReconnectMaxAttempts(t *testing.T) {
	const n = 3
	io, opens := reopenHarness(t, Reconnect{MinDelay: time.Millisecond, MaxAttempts: n}, inUse)
	waitDone(t, io)
	if got := opens.Load() - 1; got != n {
		t.Errorf("%d reopen attempts, want %d", got, n)
	}
	err := io.Err()
	var ce *ethernetip.CIPError
	if !errors.As(err, &ce) || !strings.Contains(err.Error(), "reconnect gave up (3 attempts)") {
		t.Errorf("Err = %v, want the last refusal wrapped, naming the bound", err)
	}
}

// TestReconnectMaxElapsed (RES-R01): no attempt starts past MaxElapsed from
// the timeout. MinDelay 20 ms gives waits in [10, 20], [20, 40], [40, 80]
// and [80, 160] ms: within MaxElapsed 100 ms two or three attempts start,
// never the fourth, and the reopening ends without waiting past it.
func TestReconnectMaxElapsed(t *testing.T) {
	io, opens := reopenHarness(t, Reconnect{MinDelay: 20 * time.Millisecond, MaxDelay: time.Second, MaxElapsed: 100 * time.Millisecond}, inUse)
	waitDone(t, io)
	if got := opens.Load() - 1; got < 2 || got > 3 {
		t.Errorf("%d reopen attempts within 100 ms, want 2 or 3", got)
	}
	if err := io.Err(); err == nil || !strings.Contains(err.Error(), "no attempt within 100ms") {
		t.Errorf("Err = %v, want the time budget named", err)
	}
}

// TestReconnectStopsOnPermanentFailure (RES-R01): a failure that repeating
// cannot change (here a reply whose T->O actual packet interval is 0,
// which the scanner refuses with ErrProtocol) ends the reopening after one
// attempt, without a bound configured.
func TestReconnectStopsOnPermanentFailure(t *testing.T) {
	zeroAPI := func(int32) (uint16, bool, func(cip.ForwardOpen) cip.ForwardOpenReply) {
		return 0, false, func(fo cip.ForwardOpen) cip.ForwardOpenReply {
			r := okReply(fo)
			r.TOAPI = 0
			return r
		}
	}
	io, opens := reopenHarness(t, Reconnect{MinDelay: time.Millisecond}, zeroAPI)
	waitDone(t, io)
	if got := opens.Load() - 1; got != 1 {
		t.Errorf("%d reopen attempts after a permanent failure, want 1", got)
	}
	if err := io.Err(); !errors.Is(err, ethernetip.ErrProtocol) {
		t.Errorf("Err = %v, want ErrProtocol", err)
	}
}

// TestReconnectUnboundedByDefault: without a bound, a failure worth
// repeating keeps the reopening going (as before MaxAttempts existed).
func TestReconnectUnboundedByDefault(t *testing.T) {
	io, opens := reopenHarness(t, Reconnect{MinDelay: time.Millisecond}, inUse)
	deadline := time.Now().Add(10 * time.Second)
	for opens.Load() < 20 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if opens.Load() < 20 {
		t.Fatalf("%d attempts", opens.Load())
	}
	select {
	case <-io.Done():
		t.Fatalf("the connection ended without a bound: %v", io.Err())
	default:
	}
}

func TestPermanent(t *testing.T) {
	for _, c := range []struct {
		err  error
		want bool
	}{
		{ethernetip.ErrInvalidOption, true},
		{ethernetip.ErrRefused, true},
		{ethernetip.ErrUnsupported, true},
		{ethernetip.ErrProtocol, true},
		{ethernetip.ErrTimeout, false},
		{ethernetip.ErrNotConnected, false},
		{ethernetip.ErrConnectionLost, false},
		{&ethernetip.CIPError{Status: cip.StatusConnectionFailure, Extended: []uint16{uint16(cip.ConnStatusInUse)}}, false},
	} {
		if got := permanent(c.err); got != c.want {
			t.Errorf("permanent(%v) = %v, want %v", c.err, got, c.want)
		}
	}
}
