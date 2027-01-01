// SPDX-License-Identifier: MIT

package scanner

import (
	"context"
	"errors"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/encap"
)

// TestCloseReportsARefusedForwardClose: Close and Shutdown, of a connection
// and of the scanner, return the refusal of the target; the connection is
// closed all the same, and the next call returns nil and sends nothing.
func TestCloseReportsARefusedForwardClose(t *testing.T) {
	for name, end := range map[string]func(*Scanner, *IO) error{
		"IO.Close":         func(_ *Scanner, io *IO) error { return io.Close() },
		"IO.Shutdown":      func(_ *Scanner, io *IO) error { return io.Shutdown(context.Background()) },
		"Scanner.Close":    func(s *Scanner, _ *IO) error { return s.Close() },
		"Scanner.Shutdown": func(s *Scanner, _ *IO) error { return s.Shutdown(context.Background()) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFakeTarget(t, func(fo cip.ForwardOpen) (cip.ForwardOpenReply, []encap.Item) { return okReply(fo), nil })
			f.refuseClose.Store(true)
			s := newScanner(t, dial(t, f.ln.Addr().String()))
			io, err := s.Open(ctxT(t), owner(time.Second))
			if err != nil {
				t.Fatal(err)
			}
			err = end(s, io)
			var ce *ethernetip.CIPError
			if !errors.As(err, &ce) || ce.Status != cip.StatusConnectionFailure || errors.Is(err, ethernetip.ErrClosed) {
				t.Errorf("first call: %v, want the refusal and not ErrClosed", err)
			}
			select {
			case <-io.Done():
			default:
				t.Error("the connection is open")
			}
			if err := end(s, io); err != nil {
				t.Errorf("second call: %v", err)
			}
			if n := f.closes.Load(); n != 1 {
				t.Errorf("%d Forward_Closes, want 1", n)
			}
		})
	}
}

// TestCloseOfATimedOutConnectionSendsNothing: the connection ended with its
// timeout; closing it is not an error.
func TestCloseOfATimedOutConnectionSendsNothing(t *testing.T) {
	f := newFakeTarget(t, func(fo cip.ForwardOpen) (cip.ForwardOpenReply, []encap.Item) { return okReply(fo), nil })
	s := newScanner(t, dial(t, f.ln.Addr().String()))
	io, err := s.Open(ctxT(t), expiring(5*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	<-io.Done()
	if err := io.SetOutput(make([]byte, len(io.out))); !errors.Is(err, ethernetip.ErrClosed) {
		t.Errorf("SetOutput after the timeout: %v, want ErrClosed", err)
	}
	if err := errors.Join(io.Close(), io.Shutdown(ctxT(t)), s.Close()); err != nil {
		t.Error(err)
	}
	if n := f.closes.Load(); n != 0 {
		t.Errorf("%d Forward_Closes sent, want 0", n)
	}
}

// TestLaterCloseHasItsOwnBound: a Close that waits for one that does not
// return gives up after the close timeout, with an error that says so.
func TestLaterCloseHasItsOwnBound(t *testing.T) {
	s := &Scanner{closeTimeout: 20 * time.Millisecond, closed: true, closeDone: make(chan struct{})}
	io := &IO{s: s, closeCalled: true, closeDone: make(chan struct{})}
	for name, end := range map[string]func() error{"Scanner": s.Close, "IO": io.Close} {
		if err := end(); !errors.Is(err, ethernetip.ErrClosed) || !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("%s: %v, want ErrClosed and the deadline", name, err)
		}
	}
}
