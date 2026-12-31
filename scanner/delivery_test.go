// SPDX-License-Identifier: MIT

package scanner

import (
	"math"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/internal/testenv"
)

// The application's data callbacks of the cyclic path, the target's
// Assembly.OnWrite and the scanner's OnInput, run on delivery goroutines
// (layer 4), never on the I/O endpoint's receiving goroutine.

// bigOwner is an exclusive owner of the big assemblies, with the timeout of
// expiring.
func bigOwner(rpi time.Duration) IOConfig {
	cfg := expiring(rpi)
	cfg.ConfigInstance, cfg.OutputInstance, cfg.InputInstance = 0, asmBigOut, asmBigIn
	cfg.OutputSize, cfg.InputSize = bigSize, bigSize
	return cfg
}

// TestBlockedOnWriteTimesOutNothing (C1, C5): while the target's
// OnWrite of one output blocks, neither that connection nor another one of
// the same originator times out: the target keeps receiving both for
// several connection timeouts, stores each new output, and counts what
// OnWrite missed. Once released, OnWrite sees the latest output.
func TestBlockedOnWriteTimesOutNothing(t *testing.T) {
	testenv.Undisturbed(t, 80*time.Millisecond, func(t *testenv.Attempt) {
		a := startAdapter(t, "127.0.0.1:0")
		entered := make(chan struct{})
		release, free := gate(t)
		got := make(chan []byte, 1)
		first := true
		a.out.OnWrite(func(data []byte, _ bool) {
			if first { // one call at a time
				first = false
				close(entered)
				<-release
				return
			}
			select {
			case got <- append([]byte(nil), data...):
			default:
			}
		})
		s := newScanner(t, dial(t, a.addr))
		const rpi = 5 * time.Millisecond
		alive := t.Timed() // the two connections
		blocked, err := s.Open(ctxT(t), expiring(rpi))
		if err != nil {
			t.Fatal(err)
		}
		other, err := s.Open(ctxT(t), bigOwner(rpi))
		if err != nil {
			t.Fatal(err)
		}
		select {
		case <-entered:
		case <-time.After(testenv.LeakWait):
			t.Fatal("OnWrite not called")
		}
		// Each connection times out after 64 RPIs without data: wait for
		// three timeouts' worth of datagrams at the target on both.
		const datagrams = 3 * 64
		// received is the lesser of the datagrams received on the two.
		var received uint64
		check := func() {
			t.Helper()
			least := uint64(math.MaxUint64)
			for _, io := range []*IO{blocked, other} {
				if st := io.State(); st != ethernetip.StateConnected {
					alive.Fatalf("state %v while OnWrite blocks", st)
				}
				st, ok := a.srv.IOStats(io.Info().OTConnID)
				if !ok {
					alive.Fatalf("the target timed out a connection while OnWrite blocks")
				}
				least = min(least, st.Received)
			}
			if least > received {
				received = least
				alive.Progress()
			}
		}
		check()
		end := received + datagrams
		eventually(t, testenv.LeakWait, "datagrams at the target", func() bool { check(); return received >= end })
		if n := len(a.srv.Connections()); n != 2 {
			t.Fatalf("%d connections at the target, want 2", n)
		}
		// New outputs are stored at the target while OnWrite blocks; all but
		// the one waiting for delivery are superseded.
		var want []byte
		for v := byte(1); v <= 3; v++ {
			want = []byte{v, 2, 3, 4, 5, 6, 7, 8}
			if err := blocked.SetOutput(want); err != nil {
				t.Fatal(err)
			}
			eventually(t, testenv.LeakWait, "the output stored at the target", func() bool { check(); return string(a.out.Data()) == string(want) })
		}
		if n := a.out.Superseded(); n < 2 {
			t.Fatalf("%d outputs counted as superseded, want at least 2", n)
		}
		free()
		deadline := time.After(testenv.LeakWait)
		for {
			select {
			case d := <-got:
				if string(d) == string(want) {
					return
				}
			case <-deadline:
				t.Fatal("OnWrite did not see the latest output")
			}
		}
	})
}

// TestInputDoesNotWaitForOnInput (C1, C5, C12): while OnInput blocks,
// inputs are stored at once and those not delivered are counted; the
// latest is delivered next, and storing an input allocates nothing.
func TestInputDoesNotWaitForOnInput(t *testing.T) {
	a := startAdapter(t, "127.0.0.1:0")
	entered, release := make(chan struct{}), make(chan struct{})
	got := make(chan []byte, 4)
	first := true
	cfg := owner(5 * time.Millisecond)
	cfg.OnInput = func(data []byte, _ bool, _ uint64) {
		if first {
			first = false
			close(entered)
			<-release
			return
		}
		select {
		case got <- append([]byte(nil), data...):
		default:
		}
	}
	io, err := newScanner(t, dial(t, a.addr)).Open(ctxT(t), cfg)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(testenv.LeakWait):
		t.Fatal("OnInput not called")
	}
	want := []byte{9, 8, 7, 6, 5, 4, 3, 2}
	n0 := io.Superseded()
	io.input(want, true) // returns while OnInput blocks
	io.input(want, true)
	if n := io.Superseded(); n < n0+1 {
		t.Fatalf("superseded %d after two inputs, was %d", n, n0)
	}
	if allocs := testing.AllocsPerRun(100, func() { io.input(want, true) }); allocs != 0 {
		t.Errorf("an input allocates %v", allocs)
	}
	// The target's input is the one delivered from now on.
	if err := a.in.SetData(want); err != nil {
		t.Fatal(err)
	}
	close(release)
	select {
	case d := <-got:
		if string(d) != string(want) {
			t.Fatalf("OnInput with %x, want the latest %x", d, want)
		}
	case <-time.After(testenv.LeakWait):
		t.Fatal("OnInput not called after the release")
	}
}
