// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
)

// openOwner opens an exclusive owner I/O connection of asmOut and returns
// it.
func openOwner(t *testing.T, s *Server) *ioConn {
	t.Helper()
	p := dialPeer(t, s)
	p.register()
	sock := newIOSocket(t)
	fo := fwdOpen(1, cip.TriggerCyclic, ioPath(0, asmOut, asmIn))
	p.mustOpen(fo, sock.sockaddrTO())
	s.cm.mu.Lock()
	defer s.cm.mu.Unlock()
	ic, ok := s.cm.conns[fo.Triad].(*ioConn)
	if !ok {
		t.Fatal("the I/O connection is not registered")
	}
	return ic
}

// TestOutputFreedWithRegistryEntry: an exclusive owner's output is free
// once its connection is no longer among the server's connections, so
// that an originator that opens the connection again at once (after a
// timeout) is not refused with an ownership conflict.
func TestOutputFreedWithRegistryEntry(t *testing.T) {
	s := startIOServer(t)
	ic := openOwner(t, s)
	// Hold the output: the connection's end waits for it.
	ic.out.mu.Lock()
	detached := make(chan struct{})
	go func() {
		s.cm.removeLater(ic, ethernetip.ErrTimeout)
		close(detached)
	}()
	gone := make(chan struct{})
	go func() {
		for len(s.Connections()) != 0 {
			time.Sleep(time.Millisecond)
		}
		close(gone)
	}()
	select {
	case <-gone:
		owned := ic.out.owner == ic
		ic.out.mu.Unlock()
		if owned {
			t.Fatal("the connection left the server's connections while it still owned its output")
		}
	case <-time.After(200 * time.Millisecond):
		ic.out.mu.Unlock()
	}
	within(t, detached, "the connection's end")
	within(t, gone, "the connection leaving the server's connections")
	ic.out.mu.Lock()
	owner := ic.out.owner
	ic.out.mu.Unlock()
	if owner != nil {
		t.Fatal("the output is still owned")
	}
}

// TestEndedConnectionWritesNothing: data an ended connection consumed late
// (a datagram it received as it ended) does not change the output.
func TestEndedConnectionWritesNothing(t *testing.T) {
	s := startIOServer(t)
	ic := openOwner(t, s)
	a := s.Assembly(asmOut)
	before := a.Data()
	s.cm.removeLater(ic, ethernetip.ErrTimeout)
	a.writeIO(ic, bytes.Repeat([]byte{0xAA}, asmSize), true)
	if got := a.Data(); !bytes.Equal(got, before) || a.Run() {
		t.Fatalf("output after the connection ended: %x, run %v", got, a.Run())
	}
}
