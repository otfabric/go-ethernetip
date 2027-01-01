// SPDX-License-Identifier: MIT

package e2e

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/client"
	"github.com/otfabric/go-ethernetip/internal/testenv"
	"github.com/otfabric/go-ethernetip/logix"
	"github.com/otfabric/go-ethernetip/server"
)

// readOnly are the services a viewer may send.
var readOnly = map[cip.Service]bool{
	cip.ServiceGetAttributeSingle: true, cip.ServiceGetAttributesAll: true, cip.ServiceGetAttributeList: true,
	cip.ServiceMultipleServicePacket: true, cip.ServiceUnconnectedSend: true,
	cip.ServiceReadTag: true, // Read Tag Fragmented is 0x52 too
}

// TestAuthorizerEndToEnd: an application policy over loopback with the
// client, the scanner and the logix client: the first TCP connection is
// the operator's and may do everything, the others are viewers that may
// read; refusals are answered with privilege violation and reach nothing,
// and the security events name the connection of each.
func TestAuthorizerEndToEnd(t *testing.T) {
	var operator atomic.Uint64
	var mu sync.Mutex
	var events []server.SecurityEvent
	policy := func(_ context.Context, op server.Operation) error {
		switch op.Kind {
		case server.OpConnection:
			operator.CompareAndSwap(0, op.Peer.Conn)
			return nil
		case server.OpRegisterSession, server.OpDiscovery:
			return nil
		default:
		}
		if op.Peer.Conn == operator.Load() || op.Kind == server.OpRequest && readOnly[op.Request.Service] {
			return nil
		}
		return errors.New("viewer")
	}
	a, ts := startLogixWith(t, server.WithAuthorizer(policy), server.WithSecurityEvents(func(e server.SecurityEvent) {
		mu.Lock()
		events = append(events, e)
		mu.Unlock()
	}))
	ctx := ctxT(t)
	op := dial(t, a.addr)
	viewer := dial(t, a.addr)

	// The viewer reads, and is refused what changes anything.
	if _, err := viewer.GetAttributeSingle(ctx, cip.ClassIdentity, 1, 7); err != nil {
		t.Fatalf("viewer read: %v", err)
	}
	refused := func(what string, err error) {
		t.Helper()
		if st, ok := ethernetip.StatusOf(err); !ok || st != cip.StatusPrivilegeViolation {
			t.Errorf("viewer %s: %v, want privilege violation", what, err)
		}
	}
	refused("Set_Attribute_Single", viewer.SetAttributeSingle(ctx, cip.ClassTCPIPInterface, 1, 8, []byte{9}))
	refused("Reset", viewer.Reset(ctx, cip.ClassIdentity, 1, 0))
	_, err := viewer.OpenConnection(ctx, client.ConnectionOptions{})
	refused("Forward_Open", err)
	vs := newScanner(t, viewer)
	_, err = vs.Open(ctx, exclusiveOwner(10*time.Millisecond))
	refused("I/O Forward_Open", err)
	lv := testenv.Must(logix.New(viewer))
	v, _ := logix.Ints(cip.TypeDINT, 7)
	refused("Write Tag", lv.Write(ctx, "Count", v))
	if got, err := lv.Read(ctx, "Count", 1); err != nil || got.Data[0] != 0 {
		t.Errorf("viewer Read Tag %x %v", got.Data, err)
	}
	// Carried by a Multiple Service Packet: refused within it.
	data, _ := cip.EncodeMultipleService([]cip.Request{
		{Service: cip.ServiceGetAttributeSingle, Path: cip.AttributePath(cip.ClassIdentity, 1, 7)},
		{Service: cip.ServiceSetAttributeSingle, Path: cip.AttributePath(cip.ClassTCPIPInterface, 1, 8), Data: []byte{9}},
	})
	if _, err := viewer.Do(ctx, cip.Request{Service: cip.ServiceMultipleServicePacket, Path: cip.MessageRouterPath(), Data: data}); err == nil {
		t.Error("viewer Multiple Service Packet with a write succeeded")
	}
	if ttl, err := op.GetAttributeSingle(ctx, cip.ClassTCPIPInterface, 1, 8); err != nil || ttl[0] != 1 {
		t.Fatalf("TTL %x %v: a refusal took effect", ttl, err)
	}
	if g, _ := ts.Get("Count"); g.Data[0] != 0 {
		t.Fatal("a refused tag write took effect")
	}
	if n := len(a.srv.Connections()); n != 0 {
		t.Fatalf("%d connections opened by refused Forward_Opens", n)
	}

	// The operator does everything.
	must(t, op.SetAttributeSingle(ctx, cip.ClassTCPIPInterface, 1, 8, []byte{9}))
	must(t, testenv.Must(logix.New(op)).Write(ctx, "Count", v))
	s := newScanner(t, op)
	input := make(chan struct{}, 1)
	cfg := exclusiveOwner(10 * time.Millisecond)
	cfg.OnInput = func([]byte, bool, uint64) {
		select {
		case input <- struct{}{}:
		default:
		}
	}
	io, err := s.Open(ctx, cfg)
	if err != nil {
		t.Fatalf("operator I/O: %v", err)
	}
	select {
	case <-input:
	case <-time.After(5 * time.Second):
		t.Fatal("no input")
	}
	info := io.Info()
	must(t, io.Shutdown(ctx))
	eventually(t, 3*time.Second, "I/O closed at the adapter", func() bool { return len(a.srv.Connections()) == 0 })

	mu.Lock()
	defer mu.Unlock()
	var denied, opened, closed int
	for _, e := range events {
		switch {
		case e.Kind == server.EventDecision && e.Err != nil:
			denied++
			if e.Peer.Conn == operator.Load() || e.Peer.Conn == 0 || e.Peer.Session == 0 {
				t.Errorf("refusal of %+v", e.Peer)
			}
		case e.Kind == server.EventCIPConnectionOpened && e.Connection.OTConnID == info.OTConnID:
			opened++
			if e.Peer.Conn != operator.Load() {
				t.Errorf("opened by %+v", e.Peer)
			}
		case e.Kind == server.EventCIPConnectionClosed && e.Connection.OTConnID == info.OTConnID:
			closed++
		}
	}
	// Set, Reset, the two Forward_Opens, Write Tag and the embedded Set.
	if denied != 6 || opened != 1 || closed != 1 {
		t.Errorf("%d refusals, %d opened, %d closed", denied, opened, closed)
	}
}

// startLogixWith is startLogix with server options.
func startLogixWith(t *testing.T, opts ...server.Option) (*adapter, *logix.TagServer) {
	t.Helper()
	a := startAdapter(t, opts...)
	ts := logix.NewTagServer()
	must(t, ts.AddTag("Count", cip.TypeDINT))
	ts.Attach(a.srv)
	return a, ts
}
