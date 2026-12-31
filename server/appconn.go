// SPDX-License-Identifier: MIT

package server

import (
	"crypto/tls"
	"errors"
	"net"
	"slices"
	"time"
)

// The listener of UseListeners and the connections it accepts are the
// application's code: every call of their methods runs inside the server's
// accounting (workers.Worker.App of a goroutine in s.wg), never in library
// state on a counted goroutine, under a lock of the server's, or on the
// caller of Shutdown.

// errConnMethod is the error of a method of an application's connection
// that did not return normally (logged with its stack), or that the
// server abandoned.
var errConnMethod = errors.New("the connection's method did not return normally or was abandoned")

// connCall runs f, a call of the session's connection's method named
// method, on the session goroutine: as is for a connection of the server's
// own listener, inside the session's accounting (call) for one of an
// application's listener. It reports false when f did not return
// normally, or was abandoned or not run because the server closed.
func (ss *session) connCall(method string, f func()) bool {
	if !ss.ext {
		f()
		return true
	}
	return ss.call("net.Conn."+method+" (UseListeners)", f)
}

// connReader reads the session's connection through connCall.
type connReader struct{ ss *session }

func (r connReader) Read(b []byte) (n int, err error) {
	if !r.ss.connCall("Read", func() { n, err = r.ss.conn.Read(b) }) {
		return 0, errConnMethod
	}
	return n, err
}

// closeConn closes the session's connection, once: at once for a plain
// connection of the server's own listener, on a goroutine of the server's
// (goApp) for one of an application's listener.
func (ss *session) closeConn() {
	ss.connClosed.Do(func() {
		if tc, ok := ss.conn.(*tls.Conn); ok && !ss.ext {
			// Close sends a close_notify, for up to 5 s when the peer reads
			// nothing: off the caller, which may be Shutdown, and not for
			// longer than Shutdown waits.
			ss.s.goApp("tls.Conn.Close", func() {
				t := time.AfterFunc(min(ss.s.opts.closeTimeout/2, time.Second), func() { _ = tc.NetConn().Close() })
				defer t.Stop()
				_ = tc.Close()
			})
			return
		}
		if !ss.ext {
			_ = ss.conn.Close()
			return
		}
		c := ss.conn
		ss.s.goApp("net.Conn.Close (UseListeners)", func() { _ = c.Close() })
	})
}

// closeListener closes l, the listener the server serves: at once for the
// server's own (Listen), on a goroutine of the server's (goApp) for an
// application's (app).
func (s *Server) closeListener(l net.Listener, app bool) {
	if !app {
		_ = l.Close()
		return
	}
	s.goApp("net.Listener.Close (UseListeners)", func() { _ = l.Close() })
}

// goApp runs f, the application's code named name, on a goroutine of the
// server's that nobody waits for but Shutdown: a worker of s.wg, inside
// Worker.App, which Shutdown waits for within its bound and counts past
// it. Once Shutdown stopped waiting for the server's goroutines, f still
// runs (it closes a connection that ended after Shutdown returned), and is
// counted as abandoned at once: Abandoned, and AbandonedRunning until it
// returns.
func (s *Server) goApp(name string, f func()) {
	w := s.wg.Add()
	go func() {
		defer s.wg.Done(w)
		ran := false
		w.App(func() {
			ran = true
			s.call(name, f)
		})
		if !ran {
			s.lateAbandoned.Add(1)
			s.lateRunning.Add(1)
			defer s.lateRunning.Add(-1)
			s.call(name, f)
		}
	}()
}

// ownAddr returns a copy of a, an address an application's listener or
// connection returned, that runs no code of the application's: a
// *net.TCPAddr is copied, any other address is kept as its network and
// text. Call it where a's methods may run (inside the accounting, or on
// the application's goroutine); a nil a panics.
func ownAddr(a net.Addr) net.Addr {
	switch x := a.(type) {
	case *net.TCPAddr:
		c := *x
		c.IP = slices.Clone(x.IP)
		return &c
	default:
		return textAddr{network: a.Network(), text: a.String()}
	}
}

// textAddr is an address kept as its network and text (ownAddr).
type textAddr struct{ network, text string }

func (a textAddr) Network() string { return a.network }
func (a textAddr) String() string  { return a.text }
