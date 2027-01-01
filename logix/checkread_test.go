// SPDX-License-Identifier: MIT

package logix

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/client"
	"github.com/otfabric/go-ethernetip/internal/testenv"
	"github.com/otfabric/go-ethernetip/server"
)

// CheckRead runs without the database's lock (TESTING.md, rows C1, C2,
// C3 and C7 of the TagServer).

// within waits for the result of a call running in another goroutine.
func within[T any](t *testing.T, what string, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(testenv.LeakWait):
		t.Fatalf("%s has not returned", what)
		var zero T
		return zero
	}
}

func intOf(t *testing.T, v Value) int64 {
	t.Helper()
	n, err := v.Int(0)
	must(t, err)
	return n
}

// TestTagServerCheckReadBlocks (C1): while CheckRead blocks for a read of
// one session, the application's Set, a write and a read of another
// session complete; the blocked read is then served with the data as it
// is after the check.
func TestTagServerCheckReadBlocks(t *testing.T) {
	ts, srv, a, _ := liveTagServer(t)
	entered, release := make(chan struct{}), make(chan struct{})
	var asked atomic.Bool
	ts.CheckRead(func(string) cip.GeneralStatus {
		if asked.CompareAndSwap(false, true) {
			close(entered)
			<-release
		}
		return cip.StatusSuccess
	})
	blocked := make(chan Value, 1)
	go func() {
		v, err := a.Read(context.Background(), "Count", 1)
		if err != nil {
			t.Errorf("blocked read: %v", err)
		}
		blocked <- v
	}()
	within(t, "CheckRead", entered)

	set := make(chan error, 1)
	go func() {
		v, _ := Ints(cip.TypeDINT, 7)
		set <- ts.Set("Count", v)
	}()
	must(t, within(t, "Set while CheckRead blocks", set))

	cb, err := client.Dial(context.Background(), srv.Addr().String(), client.WithTimeout(time.Minute))
	must(t, err)
	defer func() { _ = cb.Close() }()
	b := testenv.Must(New(cb))
	wrote := make(chan error, 1)
	go func() {
		v, _ := Ints(cip.TypeDINT, 8)
		wrote <- b.Write(context.Background(), "Count", v)
	}()
	must(t, within(t, "a write of another session", wrote))
	read := make(chan Value, 1)
	go func() {
		v, err := b.Read(context.Background(), "Count", 1)
		if err != nil {
			t.Errorf("read of another session: %v", err)
		}
		read <- v
	}()
	if n := intOf(t, within(t, "a read of another session", read)); n != 8 {
		t.Fatalf("read of another session %d, want 8", n)
	}
	select {
	case v := <-blocked:
		t.Fatalf("the read returned (%x) while its check blocks", v.Data)
	default:
	}
	close(release)
	if n := intOf(t, within(t, "the blocked read", blocked)); n != 8 {
		t.Fatalf("blocked read %d, want 8, the value after the check", n)
	}
}

// TestTagServerCheckReadCallsTagServer (C2, C3): CheckRead calls Set, Get
// and AddTag of its TagServer, and waits for a write of another goroutine;
// none deadlocks, and the read serves what the check left.
func TestTagServerCheckReadCallsTagServer(t *testing.T) {
	h := newHarness(t)
	h.ts.CheckRead(func(name string) cip.GeneralStatus {
		v, _ := Ints(cip.TypeDINT, 41)
		if err := h.ts.Set(name, v); err != nil {
			t.Error(err)
		}
		// A writer of another goroutine completes while the check runs.
		other := make(chan error, 1)
		go func() {
			w, _ := Ints(cip.TypeDINT, 42)
			other <- h.ts.Set(name, w)
		}()
		if err := within(t, "a Set of another goroutine", other); err != nil {
			t.Error(err)
		}
		if g, err := h.ts.Get(name); err != nil || intOf(t, g) != 42 {
			t.Errorf("Get from CheckRead %x %v", g.Data, err)
		}
		if err := h.ts.AddTag("Added", cip.TypeINT); err != nil {
			t.Error(err)
		}
		return cip.StatusSuccess
	})
	got := make(chan cip.Response, 1)
	go func() { got <- h.read("Count", 1) }()
	r := within(t, "the read", got)
	if !r.OK() || len(r.Data) != 6 || r.Data[2] != 42 {
		t.Fatalf("read %+v, want 42", r)
	}
	if _, err := h.ts.Get("Added"); err != nil {
		t.Fatal(err)
	}
}

// TestTagServerCheckReadLateAllow (C7): a CheckRead that allows the read
// after the request's context ended serves nothing; a refusal keeps its
// status.
func TestTagServerCheckReadLateAllow(t *testing.T) {
	h := newHarness(t)
	for _, st := range []cip.GeneralStatus{cip.StatusSuccess, cip.StatusPrivilegeViolation} {
		ctx, cancel := context.WithCancel(context.Background())
		h.ts.CheckRead(func(string) cip.GeneralStatus {
			cancel() // the connection ends while the check runs
			return st
		})
		r := h.ts.ServeSymbol(ctx, &server.Request{Request: cip.Request{Service: cip.ServiceReadTag, Path: h.path("Count"), Data: le16(1)}})
		want := st
		if st == cip.StatusSuccess {
			want = cip.StatusDeviceStateConflict
		}
		wantStatus(t, "late answer", r, want)
		if len(r.Data) != 0 {
			t.Fatalf("data %x served after the context ended", r.Data)
		}
	}
}
