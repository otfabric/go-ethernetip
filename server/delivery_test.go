// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"testing"
	"time"

	"github.com/otfabric/go-ethernetip/internal/testenv"
)

// I/O data reaches Assembly.OnWrite on a delivery goroutine of the
// assembly (layer 4 of the cyclic path): the I/O endpoint's receiving
// goroutine only stores the data and signals.

func within[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(testenv.LeakWait):
		t.Fatalf("%s did not happen", what)
		var zero T
		return zero
	}
}

// TestIOWriteDoesNotWaitForOnWrite (C1, C5): while OnWrite blocks, I/O
// writes return at once and are stored; those not delivered are counted,
// and the latest is delivered next.
func TestIOWriteDoesNotWaitForOnWrite(t *testing.T) {
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.AddAssembly(asmOut, AssemblyOutput, 4)
	if err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	got := make(chan []byte, 8)
	first := true
	a.OnWrite(func(data []byte, run bool) {
		if first { // OnWrite runs on one goroutine at a time
			first = false
			close(entered)
			<-release
		}
		got <- append([]byte(nil), data...)
	})
	a.writeIO(nil, []byte{1, 0, 0, 0}, true)
	within(t, entered, "OnWrite")
	for v := byte(2); v <= 9; v++ {
		a.writeIO(nil, []byte{v, 0, 0, 0}, v%2 == 0) // returns while OnWrite blocks
	}
	if d, run := a.Data(), a.Run(); d[0] != 9 || run {
		t.Fatalf("stored %x run %v, want the latest", d, run)
	}
	if n := a.Superseded(); n != 7 {
		t.Fatalf("superseded %d, want 7", n)
	}
	close(release)
	if d := within(t, got, "the blocked write"); d[0] != 1 {
		t.Fatalf("first OnWrite %x", d)
	}
	if d := within(t, got, "the latest write"); !bytes.Equal(d, []byte{9, 0, 0, 0}) {
		t.Fatalf("next OnWrite %x, want the latest", d)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	testenv.NoGoroutine(t, "latest.(*Lane).run")
}

// TestCloseAbandonsIOOnWrite (C4, C11): Server.Close returns while an I/O
// OnWrite blocks, from another goroutine past its bound and from OnWrite
// itself at once; the call is counted as abandoned, its goroutine is the
// only one left, and once it returns nothing more is delivered and no
// goroutine is left.
func TestCloseAbandonsIOOnWrite(t *testing.T) {
	for _, fromOnWrite := range []bool{false, true} {
		s, err := New(WithCloseTimeout(50 * time.Millisecond))
		if err != nil {
			t.Fatal(err)
		}
		a, err := s.AddAssembly(asmOut, AssemblyOutput, 4)
		if err != nil {
			t.Fatal(err)
		}
		entered, release, closed := make(chan struct{}), make(chan struct{}), make(chan error, 1)
		calls := 0
		a.OnWrite(func([]byte, bool) {
			calls++
			if calls > 1 {
				return
			}
			close(entered)
			if fromOnWrite {
				closed <- s.Close()
			}
			<-release
		})
		a.writeIO(nil, []byte{1, 0, 0, 0}, true)
		within(t, entered, "OnWrite")
		a.writeIO(nil, []byte{2, 0, 0, 0}, true) // waits behind the call
		if !fromOnWrite {
			go func() { closed <- s.Close() }()
		}
		if err := within(t, closed, "Close"); err != nil {
			t.Fatal(err)
		}
		if n := s.Abandoned(); n != 1 {
			t.Fatalf("Abandoned = %d while OnWrite blocks, want 1", n)
		}
		testenv.Abandoned(t, "server.TestCloseAbandonsIOOnWrite")
		close(release)
		testenv.NoGoroutine(t, "latest.(*Lane).run")
		if calls != 1 {
			t.Fatalf("%d OnWrite calls, want 1: delivered after Close", calls)
		}
	}
}

// TestIOWriteAllocations (C12): an I/O write allocates nothing, with or
// without OnWrite.
func TestIOWriteAllocations(t *testing.T) {
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	a, err := s.AddAssembly(asmOut, AssemblyOutput, 4)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte{1, 2, 3, 4}
	if n := testing.AllocsPerRun(100, func() { a.writeIO(nil, data, true) }); n != 0 {
		t.Errorf("without OnWrite: %v allocations", n)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	first := true
	a.OnWrite(func([]byte, bool) {
		if first {
			first = false
			close(entered)
			<-release
		}
	})
	a.writeIO(nil, data, true)
	within(t, entered, "OnWrite")
	if n := testing.AllocsPerRun(100, func() { a.writeIO(nil, data, true) }); n != 0 {
		t.Errorf("with OnWrite: %v allocations", n)
	}
	close(release)
}
