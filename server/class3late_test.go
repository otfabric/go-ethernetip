// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/encap"
	"github.com/otfabric/go-ethernetip/internal/testenv"
)

// Late results on Class 3 connections (TESTING.md, row C7 of the server).

// TestClass3LateReply (C7): a handler that returns after its Class 3
// connection timed out sends no reply on it.
func TestClass3LateReply(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	timedOut := make(chan struct{}, 1)
	s := startServer(t, WithSecurityEvents(func(e SecurityEvent) {
		if e.Kind == EventCIPConnectionClosed && errors.Is(e.Err, ethernetip.ErrTimeout) {
			select {
			case timedOut <- struct{}{}:
			default:
			}
		}
	}))
	o := NewObject(0x65, 1)
	o.AddInstance(1)
	o.HandleService(0x4B, func(context.Context, *Request) cip.Response {
		close(entered)
		<-release
		return cip.Response{Data: []byte{1}}
	})
	s.RegisterObject(o)
	p := dialPeer(t, s)
	p.register()
	fo := fwdOpen(3, cip.TriggerApplication, explicitPath)
	fo.OTRPI, fo.TimeoutMultiplier = 50_000, 0 // 200 ms
	reply, _ := p.mustOpen(fo)
	msg, err := cip.Request{Service: 0x4B, Path: cip.ObjectPath(0x65, 1)}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	data, err := encap.RRData{Items: []encap.Item{encap.ConnectedAddress(reply.OTConnID),
		{Type: encap.ItemConnectedData, Data: append([]byte{1, 0}, msg...)}}}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	p.send(encap.CommandSendUnitData, p.handle, data)
	select {
	case <-entered:
	case <-time.After(testenv.LeakWait):
		t.Fatal("the handler was not called")
	}
	select {
	case <-timedOut:
	case <-time.After(testenv.LeakWait):
		t.Fatal("the connection did not time out")
	}
	close(release)
	p.expectSilence(300 * time.Millisecond)
}

// TestClass3OpenAfterDisconnect (C7): a Class 3 Forward_Open allowed
// before its session ended and committed after it opens no connection.
func TestClass3OpenAfterDisconnect(t *testing.T) {
	var cur atomic.Pointer[Server]
	result := make(chan SecurityEventKind, 4)
	s := startServer(t,
		WithAuthorizer(func(context.Context, Operation) error { return nil }),
		WithSecurityEvents(func(e SecurityEvent) {
			switch {
			case e.Kind == EventDecision && e.Op == OpForwardOpen && e.Err == nil:
				// Allowed: the session ends before the commit.
				cur.Load().Disconnect(e.Peer.Conn)
			case e.Kind == EventCIPConnectionOpened, e.Kind == EventForwardOpenRefused:
				result <- e.Kind
			}
		}))
	cur.Store(s)
	p := dialPeer(t, s)
	p.register()
	_, _ = p.openNoFatal(class3())
	select {
	case k := <-result:
		if k != EventForwardOpenRefused {
			t.Fatalf("%v, want EventForwardOpenRefused", k)
		}
	case <-time.After(testenv.LeakWait):
		t.Fatal("the Forward_Open was not finished")
	}
	if c := s.Connections(); len(c) != 0 {
		t.Fatalf("connections of an ended session: %+v", c)
	}
}
