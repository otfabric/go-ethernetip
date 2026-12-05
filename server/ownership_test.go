// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"sync"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/implicit"
	"github.com/otfabric/go-ethernetip/internal/iohook"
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

// TestOwnerChangeKeepsStaleData: data a connection consumed as it ended,
// held between the connection's check that it is open and the store in
// its output, does not land in the output once another connection owns
// it. The consumer is gated in that window: connection A's datagram enters
// it, A ends, B opens and owns the output, then the gate opens.
func TestOwnerChangeKeepsStaleData(t *testing.T) {
	entered, release, stored := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var once sync.Once
	set := iohook.SetConsumer
	t.Cleanup(func() { iohook.SetConsumer = set })
	iohook.SetConsumer = func(cfg any, consume func([]byte, bool)) {
		set(cfg, func(data []byte, run bool) {
			if data[0] != 0xAA {
				consume(data, run)
				return
			}
			once.Do(func() {
				close(entered)
				<-release
				consume(data, run)
				close(stored)
			})
		})
	}
	s := startIOServer(t)
	a := s.Assembly(asmOut)

	pa := dialPeer(t, s)
	pa.register()
	sockA := newIOSocket(t)
	foA := fwdOpen(1, cip.TriggerCyclic, ioPath(0, asmOut, asmIn))
	replyA, _ := pa.mustOpen(foA, sockA.sockaddrTO())
	sockA.sendIO(s, replyA.OTConnID, 1, implicit.AppendPayload(nil, 1, implicit.FormatHeader32,
		implicit.Payload{SeqCount: 1, Header: implicit.RunBit, Data: bytes.Repeat([]byte{0xAA}, asmSize)}))
	within(t, entered, "A's datagram in the consumer")

	if r := pa.close(foA.Triad, foA.Path); !r.OK() {
		close(release)
		t.Fatalf("Forward_Close of A: %s", r.Status)
	}
	pb := dialPeer(t, s)
	pb.register()
	sockB := newIOSocket(t)
	foB := fwdOpen(1, cip.TriggerCyclic, ioPath(0, asmOut, asmIn))
	if r, _ := pb.open(foB, sockB.sockaddrTO()); !r.OK() {
		close(release)
		t.Fatalf("Forward_Open of B: %s", r.Status)
	}
	before := a.Data()
	close(release)
	within(t, stored, "A's datagram stored or dropped")
	if got := a.Data(); !bytes.Equal(got, before) || a.Run() {
		t.Fatalf("B's output holds A's data after B opened: %x, run %v", got, a.Run())
	}
}
