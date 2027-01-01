// SPDX-License-Identifier: MIT

package client

import (
	"bytes"
	"context"
	"errors"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/encap"
	"github.com/otfabric/go-ethernetip/server"
)

// Application code that ends the library goroutine it is called on with
// runtime.Goexit: the client goes on without the work that goroutine had
// in hand, and Close returns.

// exitingMetrics implements Metrics and RequestMetrics: the hook armed
// ends its goroutine the first time it is called once armed.
type exitingMetrics struct {
	mu    sync.Mutex
	armed string
	exits atomic.Int32
}

func (m *exitingMetrics) arm(name string) {
	m.mu.Lock()
	m.armed = name
	m.mu.Unlock()
}

func (m *exitingMetrics) hook(name string) {
	m.mu.Lock()
	hit := m.armed == name
	if hit {
		m.armed = ""
	}
	m.mu.Unlock()
	if hit {
		m.exits.Add(1)
		runtime.Goexit()
	}
}

func (m *exitingMetrics) OnConnect(net.Addr)                        { m.hook("OnConnect") }
func (m *exitingMetrics) OnDisconnect(net.Addr, error)              { m.hook("OnDisconnect") }
func (m *exitingMetrics) OnPacketSent(net.Addr, encap.Command, int) { m.hook("OnPacketSent") }
func (m *exitingMetrics) OnPacketReceived(net.Addr, encap.Command, int) {
	m.hook("OnPacketReceived")
}
func (m *exitingMetrics) OnDecodeError(net.Addr, error)   { m.hook("OnDecodeError") }
func (m *exitingMetrics) OnRequest(net.Addr, cip.Service) { m.hook("OnRequest") }
func (m *exitingMetrics) OnRequestDone(net.Addr, cip.Service, time.Duration, error) {
	m.hook("OnRequestDone")
}

// closesWithin fails the test when c.Close does not return within d.
func closesWithin(t *testing.T, c *Client, d time.Duration) {
	t.Helper()
	done := make(chan struct{})
	go func() { _ = c.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatal("Close did not return")
	}
}

// TestReaderHookExits: OnPacketReceived ends its goroutine, which is not
// the session's reader: the reply is delivered, the next request is
// answered, the state stays connected and Close returns.
func TestReaderHookExits(t *testing.T) {
	_, addr := startServer(t)
	m := &exitingMetrics{}
	c := dialT(t, addr, WithMetrics(m), WithTimeout(300*time.Millisecond))
	ctx := ctxT(t)
	m.arm("OnPacketReceived")
	if v, err := c.GetAttributeSingle(ctx, cip.ClassIdentity, 1, 1); err != nil || len(v) != 2 {
		t.Fatalf("request whose report ended its goroutine: %x %v", v, err)
	}
	eventually(t, 5*time.Second, "OnPacketReceived called", func() bool { return m.exits.Load() == 1 })
	if v, err := c.GetAttributeSingle(ctx, cip.ClassIdentity, 1, 1); err != nil || len(v) != 2 {
		t.Fatalf("next request: %x %v", v, err)
	}
	if st := c.State(); st != ethernetip.StateConnected || m.exits.Load() != 1 {
		t.Errorf("state %v, %d exits", st, m.exits.Load())
	}
	closesWithin(t, c, 5*time.Second)
}

// TestDecodeErrorHookExits: OnDecodeError called for a malformed
// SendUnitData ends its goroutine: the reader goes on, the reply that
// follows it is delivered, and Close returns.
func TestDecodeErrorHookExits(t *testing.T) {
	m := &exitingMetrics{}
	ctx := ctxT(t)
	f := fakeConnTarget(t, nil, func(p *peer, pkt encap.Packet, toID uint32, seq uint16, req cip.Request) {
		ok, _ := cip.Response{Service: req.Service, Data: []byte{7, 0}}.Encode()
		p.send(t, encap.Packet{Header: encap.Header{Command: encap.CommandSendUnitData, Session: pkt.Session}, Data: []byte{1}})
		unitReply(t, p, pkt, toID, seq, ok)
	})
	c := dialT(t, f.addr(), WithMetrics(m))
	cn, err := c.OpenConnection(ctx, ConnectionOptions{})
	if err != nil {
		t.Fatal(err)
	}
	m.arm("OnDecodeError")
	if v, err := cn.GetAttributeSingle(ctx, cip.ClassIdentity, 1, 1); err != nil || !bytes.Equal(v, []byte{7, 0}) {
		t.Fatalf("GetAttributeSingle = %x, %v", v, err)
	}
	// OnDecodeError runs off the reader, which goes on meanwhile.
	eventually(t, 5*time.Second, "OnDecodeError called", func() bool { return m.exits.Load() == 1 })
	closesWithin(t, c, 5*time.Second)
}

// TestStateHandlerExitsAtConnect: a state handler that ends the Dial
// goroutine when the session is connected: the session's reader runs
// nonetheless, and notices the session's loss.
func TestStateHandlerExitsAtConnect(t *testing.T) {
	srv, addr := startServer(t)
	lost := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = Dial(ctxT(t), addr, WithStateHandler(func(s ethernetip.State, _ error) {
			switch s {
			case ethernetip.StateConnected:
				runtime.Goexit()
			case ethernetip.StateDisconnected:
				close(lost)
			default:
			}
		}))
	}()
	<-done
	eventually(t, 5*time.Second, "the session registered", func() bool { return srv.Sessions() == 1 })
	_ = srv.Close()
	select {
	case <-lost:
	case <-time.After(5 * time.Second):
		t.Fatal("the loss of the session not noticed: no reader")
	}
}

// TestStateHandlerExitsAtLoss: a state handler that ends the reader when
// the session is lost: the request in progress fails first, and Close
// returns.
func TestStateHandlerExitsAtLoss(t *testing.T) {
	hold := make(chan struct{})
	sent := make(chan struct{}, 1)
	f := newFakeTarget(t, func(p *peer, pkt encap.Packet) {
		sent <- struct{}{}
		<-hold
		_ = p.conn.Close()
	})
	var failed atomic.Bool
	reported := make(chan struct{}, 1)
	c := dialT(t, f.addr(), WithTimeout(5*time.Second), WithStateHandler(func(s ethernetip.State, _ error) {
		if s == ethernetip.StateDisconnected {
			reported <- struct{}{}
			// The request in progress failed before: its goroutine
			// returns while the handler runs.
			deadline := time.Now().Add(2 * time.Second)
			for !failed.Load() && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
			if !failed.Load() {
				t.Error("state handler before the request in progress failed")
			}
			runtime.Goexit()
		}
	}))
	errc := make(chan error, 1)
	go func() {
		_, err := c.GetAttributeSingle(context.Background(), cip.ClassIdentity, 1, 1)
		failed.Store(true)
		errc <- err
	}()
	<-sent
	close(hold)
	if err := <-errc; !errors.Is(err, ethernetip.ErrConnectionLost) {
		t.Errorf("request in progress: %v", err)
	}
	<-reported
	if st := c.State(); st != ethernetip.StateDisconnected {
		t.Errorf("state %v", st)
	}
	closesWithin(t, c, 5*time.Second)
}

// TestConnectHookExits: OnConnect ends the Dial goroutine: the TCP
// connection is closed, not left to the target.
func TestConnectHookExits(t *testing.T) {
	var mu sync.Mutex
	var events []server.SecurityEvent
	_, addr := startServer(t, server.WithSecurityEvents(func(e server.SecurityEvent) {
		mu.Lock()
		events = append(events, e)
		mu.Unlock()
	}))
	m := &exitingMetrics{}
	m.arm("OnConnect")
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = Dial(ctxT(t), addr, WithMetrics(m))
	}()
	<-done
	eventually(t, 5*time.Second, "the connection closed", func() bool {
		mu.Lock()
		defer mu.Unlock()
		for _, e := range events {
			if e.Kind == server.EventConnectionClosed {
				return true
			}
		}
		return false
	})
}

// TestRequestHooksExit: OnRequest and OnRequestDone that end the
// requesting goroutine leave the client's pending requests free.
func TestRequestHooksExit(t *testing.T) {
	_, addr := startServer(t)
	m := &exitingMetrics{}
	c := dialT(t, addr, WithMetrics(m), WithMaxPending(1))
	for _, hook := range []string{"OnRequest", "OnRequestDone"} {
		m.arm(hook)
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _ = c.GetAttributeSingle(ctxT(t), cip.ClassIdentity, 1, 1)
		}()
		<-done
		if _, err := c.GetAttributeSingle(ctxT(t), cip.ClassIdentity, 1, 1); err != nil {
			t.Errorf("after %s ended its goroutine: %v", hook, err)
		}
	}
	if m.exits.Load() != 2 {
		t.Errorf("%d exits", m.exits.Load())
	}
}

// TestAllowedServices: a request with a service, or carrying one, that is
// not allowed is refused before anything is sent.
func TestAllowedServices(t *testing.T) {
	var mu sync.Mutex
	var seen []cip.Service
	_, addr := startServer(t, server.WithAuthorizer(func(_ context.Context, op server.Operation) error {
		if op.Kind == server.OpRequest || op.Kind == server.OpForwardOpen {
			mu.Lock()
			seen = append(seen, op.Request.Service)
			mu.Unlock()
		}
		return nil
	}))
	rm := &countingRequests{}
	ctx := ctxT(t)
	c := dialT(t, addr, WithMetrics(rm), WithAllowedServices(cip.ServiceGetAttributeSingle, cip.ServiceMultipleServicePacket,
		cip.ServiceUnconnectedSend, cip.ServiceForwardOpen, cip.ServiceForwardClose))
	if _, err := c.GetAttributeSingle(ctx, cip.ClassIdentity, 1, 1); err != nil {
		t.Fatal(err)
	}
	set := cip.Request{Service: cip.ServiceSetAttributeSingle, Path: cip.AttributePath(cip.ClassTCPIPInterface, 1, 8), Data: []byte{9}}
	get := cip.Request{Service: cip.ServiceGetAttributeSingle, Path: cip.AttributePath(cip.ClassIdentity, 1, 1)}
	msp := func(reqs ...cip.Request) cip.Request {
		data, err := cip.EncodeMultipleService(reqs)
		if err != nil {
			t.Fatal(err)
		}
		return cip.Request{Service: cip.ServiceMultipleServicePacket, Path: cip.MessageRouterPath(), Data: data}
	}
	us := func(req cip.Request) cip.Request {
		data, err := cip.UnconnectedSend{PriorityTick: 10, TimeoutTicks: 10, Request: req,
			Route: cip.Path{cip.PortSegment{Port: 1, Link: []byte{0}}}}.Encode()
		if err != nil {
			t.Fatal(err)
		}
		return cip.Request{Service: cip.ServiceUnconnectedSend, Path: cip.ConnectionManagerPath(), Data: data}
	}
	deep := get
	for range maxCarried + 1 {
		deep = msp(deep)
	}
	for name, req := range map[string]cip.Request{
		"Set_Attribute_Single":            set,
		"in a Multiple Service Packet":    msp(get, set),
		"in an Unconnected_Send":          us(set),
		"in both":                         msp(us(set)),
		"too deep":                        deep,
		"Multiple Service Packet garbage": {Service: cip.ServiceMultipleServicePacket, Path: cip.MessageRouterPath(), Data: []byte{9}},
		"Unconnected_Send garbage":        {Service: cip.ServiceUnconnectedSend, Path: cip.ConnectionManagerPath(), Data: []byte{9}},
	} {
		if _, err := c.Do(ctx, req); !errors.Is(err, ethernetip.ErrRefused) {
			t.Errorf("%s: %v, want ErrRefused", name, err)
		}
	}
	if err := c.SetAttributeSingle(ctx, cip.ClassTCPIPInterface, 1, 8, []byte{9}); !errors.Is(err, ethernetip.ErrRefused) {
		t.Errorf("SetAttributeSingle: %v", err)
	}
	if _, err := c.DoRoute(ctx, set, cip.Path{cip.PortSegment{Port: 1, Link: []byte{0}}}); !errors.Is(err, ethernetip.ErrRefused) {
		t.Errorf("DoRoute: %v", err)
	}
	// Allowed ones carried are sent.
	if _, err := c.Do(ctx, msp(get, get)); err != nil {
		t.Errorf("allowed Multiple Service Packet: %v", err)
	}
	if _, err := c.DoRoute(ctx, get, cip.Path{cip.PortSegment{Port: 1, Link: []byte{0}}}); err != nil {
		t.Errorf("allowed DoRoute: %v", err)
	}
	// A Class 3 connection checks its requests too.
	cn, err := c.OpenConnection(ctx, ConnectionOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cn.Do(ctx, set); !errors.Is(err, ethernetip.ErrRefused) {
		t.Errorf("Conn.Do: %v", err)
	}
	if _, err := cn.GetAttributeSingle(ctx, cip.ClassIdentity, 1, 1); err != nil {
		t.Errorf("Conn GetAttributeSingle: %v", err)
	}
	if err := cn.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	for _, s := range seen {
		if s == cip.ServiceSetAttributeSingle {
			t.Error("a refused service reached the target")
		}
	}
	mu.Unlock()
	if n := rm.requests.Load(); n != 6 {
		// Get, the Multiple Service Packet, the routed Get, Forward_Open,
		// the connected Get, Forward_Close: none refused is reported.
		t.Errorf("%d requests reported", n)
	}

	// None allowed.
	c2 := dialT(t, addr, WithAllowedServices())
	if _, err := c2.GetAttributeSingle(ctx, cip.ClassIdentity, 1, 1); !errors.Is(err, ethernetip.ErrRefused) {
		t.Errorf("empty list: %v", err)
	}
	if _, err := c2.OpenConnection(ctx, ConnectionOptions{}); !errors.Is(err, ethernetip.ErrRefused) {
		t.Errorf("Forward_Open with an empty list: %v", err)
	}
}

// countingRequests counts the requests reported to RequestMetrics.
type countingRequests struct {
	ethernetip.NopMetrics
	requests atomic.Int32
}

func (m *countingRequests) OnRequest(net.Addr, cip.Service) { m.requests.Add(1) }
func (*countingRequests) OnRequestDone(net.Addr, cip.Service, time.Duration, error) {
}

// TestAllowedServicesMalformed: an embedded request that does not decode
// is refused, and a service with the reply bit is not an option.
func TestAllowedServicesMalformed(t *testing.T) {
	_, addr := startServer(t)
	c := dialT(t, addr, WithAllowedServices(cip.ServiceMultipleServicePacket, cip.ServiceGetAttributeSingle))
	// One embedded request of one octet: no path size.
	bad := cip.Request{Service: cip.ServiceMultipleServicePacket, Path: cip.MessageRouterPath(), Data: []byte{1, 0, 4, 0, 0x0E}}
	if _, err := c.Do(ctxT(t), bad); !errors.Is(err, ethernetip.ErrRefused) {
		t.Errorf("undecodable embedded request: %v", err)
	}
	if _, err := Dial(ctxT(t), addr, WithAllowedServices(cip.ServiceGetAttributeSingle|cip.ReplyBit)); !errors.Is(err, ethernetip.ErrInvalidOption) {
		t.Errorf("reply bit: %v", err)
	}
}

// TestDisconnectHookExits: OnDisconnect ends the reader as the session
// ends: the client reports the loss and Close returns.
func TestDisconnectHookExits(t *testing.T) {
	srv, addr := startServer(t)
	m := &exitingMetrics{}
	m.arm("OnDisconnect")
	c := dialT(t, addr, WithMetrics(m))
	_ = srv.Close()
	eventually(t, 5*time.Second, "the loss", func() bool { return c.State() == ethernetip.StateDisconnected && m.exits.Load() == 1 })
	closesWithin(t, c, 5*time.Second)
	if _, err := c.GetAttributeSingle(ctxT(t), cip.ClassIdentity, 1, 1); !errors.Is(err, ethernetip.ErrClosed) {
		t.Errorf("after Close: %v", err)
	}
}
