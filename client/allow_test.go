// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"errors"
	"net"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/encap"
	"github.com/otfabric/go-ethernetip/server"
)

// sentRecorder records the encapsulation commands a client sent, the
// requests it reported, and its security events.
type sentRecorder struct {
	ethernetip.NopMetrics
	mu       sync.Mutex
	sent     []encap.Command
	requests int
	events   []SecurityEvent
}

func (m *sentRecorder) OnPacketSent(_ net.Addr, cmd encap.Command, _ int) {
	m.mu.Lock()
	m.sent = append(m.sent, cmd)
	m.mu.Unlock()
}

func (m *sentRecorder) OnRequest(net.Addr, cip.Service) {
	m.mu.Lock()
	m.requests++
	m.mu.Unlock()
}

func (*sentRecorder) OnRequestDone(net.Addr, cip.Service, time.Duration, error) {}

func (m *sentRecorder) event(e SecurityEvent) {
	m.mu.Lock()
	m.events = append(m.events, e)
	m.mu.Unlock()
}

// reset forgets what was recorded.
func (m *sentRecorder) reset() {
	m.mu.Lock()
	m.sent, m.requests, m.events = nil, 0, nil
	m.mu.Unlock()
}

func (m *sentRecorder) snapshot() ([]encap.Command, int, []SecurityEvent) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.sent), m.requests, slices.Clone(m.events)
}

// refusal returns the *RefusedError of err, failing the test when err is
// not one or does not match ethernetip.ErrRefused.
func refusal(t *testing.T, what string, err error) *RefusedError {
	t.Helper()
	var re *RefusedError
	if !errors.As(err, &re) || !errors.Is(err, ethernetip.ErrRefused) {
		t.Fatalf("%s: %v, want a *RefusedError", what, err)
	}
	return re
}

// checkRefused checks that err is the refusal of list for command cmd,
// that it was reported once as the only event with session and connID,
// and that nothing was sent or reported as a request meanwhile. It returns
// a copy of the refusal.
func checkRefused(t *testing.T, m *sentRecorder, what string, err error, list AllowList, cmd encap.Command, session, connID uint32) RefusedError {
	t.Helper()
	re := refusal(t, what, err)
	if re.List != list || re.Command != cmd {
		t.Errorf("%s: refused by %s for %s, want %s for %s", what, re.List, re.Command, list, cmd)
	}
	sent, requests, events := m.snapshot()
	if len(sent) != 0 || requests != 0 {
		t.Errorf("%s: sent %v, %d requests reported", what, sent, requests)
	}
	if len(events) != 1 {
		t.Fatalf("%s: %d events", what, len(events))
	}
	ev := events[0]
	if ev.Kind != EventRefused || ev.Session != session || ev.ConnID != connID || ev.Err != error(re) || ev.Target == "" {
		t.Errorf("%s: event %+v, want session %d, connection %d", what, ev, session, connID)
	}
	m.reset()
	return *re
}

// TestAllowedCommands: each command a client sends is refused, before
// anything is sent and with an event, when WithAllowedCommands does not
// allow it; the others are sent.
func TestAllowedCommands(t *testing.T) {
	var unregistered atomic.Int32
	_, addr := startServer(t, server.WithSecurityEvents(func(e server.SecurityEvent) {
		if e.Kind == server.EventConnectionClosed {
			unregistered.Add(1)
		}
	}))
	ctx := ctxT(t)
	all := []encap.Command{encap.CommandRegisterSession, encap.CommandUnRegisterSession, encap.CommandListIdentity,
		encap.CommandListServices, encap.CommandListInterfaces, encap.CommandSendRRData, encap.CommandSendUnitData}
	without := func(cmd encap.Command) []encap.Command {
		return slices.DeleteFunc(slices.Clone(all), func(c encap.Command) bool { return c == cmd })
	}
	dialWith := func(m *sentRecorder, cmds []encap.Command, more ...Option) *Client {
		c := dialT(t, addr, append([]Option{WithMetrics(m), WithSecurityEvents(m.event), WithAllowedCommands(cmds...)}, more...)...)
		m.reset()
		return c
	}

	// Everything allowed: everything is sent.
	m := &sentRecorder{}
	c := dialWith(m, all)
	if _, err := c.ListIdentity(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ListServices(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ListInterfaces(ctx); err != nil {
		t.Fatal(err)
	}
	cn, err := c.OpenConnection(ctx, ConnectionOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cn.Identity(ctx); err != nil {
		t.Fatal(err)
	}
	if err := cn.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if sent, _, events := m.snapshot(); len(events) != 0 || !slices.Contains(sent, encap.CommandUnRegisterSession) {
		t.Errorf("all allowed: sent %v, events %v", sent, events)
	}

	// The discovery commands over TCP.
	for _, tc := range []struct {
		cmd  encap.Command
		call func(*Client) error
	}{
		{encap.CommandListIdentity, func(c *Client) error { _, err := c.ListIdentity(ctx); return err }},
		{encap.CommandListServices, func(c *Client) error { _, err := c.ListServices(ctx); return err }},
		{encap.CommandListInterfaces, func(c *Client) error { _, err := c.ListInterfaces(ctx); return err }},
	} {
		m := &sentRecorder{}
		c := dialWith(m, without(tc.cmd))
		re := checkRefused(t, m, tc.cmd.String(), tc.call(c), ListCommands, tc.cmd, c.Session(), 0)
		if re.Service != 0 || re.Path != nil || re.Err != nil {
			t.Errorf("%s: %+v", tc.cmd, re)
		}
		if _, err := c.Identity(ctx); err != nil {
			t.Errorf("%s refused, then a request: %v", tc.cmd, err)
		}
	}

	// SendRRData: every unconnected request, Forward_Open included.
	m = &sentRecorder{}
	c = dialWith(m, without(encap.CommandSendRRData))
	_, err = c.Identity(ctx)
	checkRefused(t, m, "Identity", err, ListCommands, encap.CommandSendRRData, c.Session(), 0)
	_, err = c.OpenConnection(ctx, ConnectionOptions{})
	checkRefused(t, m, "OpenConnection", err, ListCommands, encap.CommandSendRRData, c.Session(), 0)
	if _, err := c.ListIdentity(ctx); err != nil {
		t.Errorf("ListIdentity: %v", err)
	}

	// SendUnitData: the requests of a Class 3 connection.
	m = &sentRecorder{}
	c = dialWith(m, without(encap.CommandSendUnitData))
	cn, err = c.OpenConnection(ctx, ConnectionOptions{})
	if err != nil {
		t.Fatal(err)
	}
	m.reset()
	_, err = cn.Identity(ctx)
	checkRefused(t, m, "Conn.Identity", err, ListCommands, encap.CommandSendUnitData, c.Session(), cn.Info().OTConnID)
	if err := cn.Shutdown(ctx); err != nil {
		t.Errorf("Conn.Close: %v", err)
	}

	// UnRegisterSession: Close closes the connection without it.
	m = &sentRecorder{}
	c = dialWith(m, without(encap.CommandUnRegisterSession))
	before := unregistered.Load()
	session := c.Session()
	if err := c.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	if c.State() != ethernetip.StateDisconnected {
		t.Errorf("state %s after Close", c.State())
	}
	checkRefused(t, m, "Close", firstEventErr(m), ListCommands, encap.CommandUnRegisterSession, session, 0)
	eventually(t, 5*time.Second, "the server to see the connection end", func() bool { return unregistered.Load() > before })

	// RegisterSession: nothing is dialed, Dial and every reconnection fail.
	m = &sentRecorder{}
	var dials atomic.Int32
	d := countingDialer{n: &dials}
	_, err = Dial(ctx, addr, WithDialer(d), WithMetrics(m), WithSecurityEvents(m.event), WithAllowedCommands(without(encap.CommandRegisterSession)...))
	if !errors.Is(err, ethernetip.ErrConnectFailed) {
		t.Errorf("Dial: %v, want ErrConnectFailed", err)
	}
	checkRefused(t, m, "Dial", err, ListCommands, encap.CommandRegisterSession, 0, 0)
	c, err = New(addr, WithDialer(d), WithAutoReconnect(), WithSecurityEvents(m.event), WithAllowedCommands(without(encap.CommandRegisterSession)...))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Identity(ctx); !errors.Is(err, ethernetip.ErrConnectFailed) || !errors.Is(err, ethernetip.ErrRefused) {
		t.Errorf("reconnection: %v", err)
	}
	if c.State() != ethernetip.StateDisconnected || dials.Load() != 0 {
		t.Errorf("state %s, %d dials", c.State(), dials.Load())
	}
	_ = c.Close()

	// None allowed.
	if _, err := Dial(ctx, addr, WithAllowedCommands()); !errors.Is(err, ethernetip.ErrRefused) {
		t.Errorf("empty list: %v", err)
	}
}

// firstEventErr returns the error of the first event recorded.
func firstEventErr(m *sentRecorder) error {
	_, _, events := m.snapshot()
	if len(events) == 0 {
		return nil
	}
	return events[0].Err
}

// countingDialer counts its dials and dials TCP.
type countingDialer struct{ n *atomic.Int32 }

func (d countingDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d.n.Add(1)
	var nd net.Dialer
	return nd.DialContext(ctx, network, addr)
}

// TestAllowedCommandsInvalid: only the commands a client sends are
// options.
func TestAllowedCommandsInvalid(t *testing.T) {
	for _, cmd := range []encap.Command{encap.CommandNOP, encap.CommandIndicateStatus, encap.CommandCancel, 0x1234} {
		if _, err := New("127.0.0.1", WithAllowedCommands(encap.CommandSendRRData, cmd)); !errors.Is(err, ethernetip.ErrInvalidOption) {
			t.Errorf("%s: %v", cmd, err)
		}
	}
}

// TestAllowedConnections: a Forward_Open is refused, before anything is
// sent and with an event, unless its connection path addresses an allowed
// one, however it is sent; the route, the key, network and data segments
// and the width of a logical value do not count.
func TestAllowedConnections(t *testing.T) {
	var mu sync.Mutex
	var opened []cip.Path
	_, addr := startServer(t, server.WithAuthorizer(func(_ context.Context, op server.Operation) error {
		if op.Kind == server.OpForwardOpen {
			mu.Lock()
			opened = append(opened, op.Open.ForwardOpen.Path)
			mu.Unlock()
		}
		return nil
	}))
	ctx := ctxT(t)
	ioPath := cip.Path{cip.ClassSegment(cip.ClassAssembly), cip.InstanceSegment(151),
		cip.ConnectionPointSegment(150), cip.ConnectionPointSegment(100)}
	m := &sentRecorder{}
	c := dialT(t, addr, WithMetrics(m), WithSecurityEvents(m.event), WithAllowedConnections(ioPath,
		// Written with the key and a 16-bit class: the same as the
		// Message Router.
		cip.Path{cip.KeySegment{}, cip.LogicalSegment{Type: cip.LogicalClass, Value: uint32(cip.ClassMessageRouter), Format: cip.Format16},
			cip.InstanceSegment(1)}))
	m.reset()

	// The Message Router is allowed, through Forward_Open and Large_Forward_Open.
	for _, large := range []bool{false, true} {
		cn, err := c.OpenConnection(ctx, ConnectionOptions{Large: large})
		if err != nil {
			t.Fatalf("large %v: %v", large, err)
		}
		if err := cn.Shutdown(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, events := m.snapshot(); len(events) != 0 {
		t.Errorf("allowed: %v", events)
	}
	m.reset()

	// Another object is not.
	identity := cip.ObjectPath(cip.ClassIdentity, 1)
	_, err := c.OpenConnection(ctx, ConnectionOptions{Path: identity})
	re := checkRefused(t, m, "OpenConnection", err, ListConnections, encap.CommandSendRRData, c.Session(), 0)
	if re.Service != cip.ServiceForwardOpen || !slices.Equal(applicationPath(re.Path), identity) || re.Err != nil ||
		!strings.Contains(re.Error(), "Forward_Open of connection path") {
		t.Errorf("refusal %+v: %v", re, re)
	}
	_, err = c.OpenConnection(ctx, ConnectionOptions{Path: identity, Large: true})
	if re := checkRefused(t, m, "Large", err, ListConnections, encap.CommandSendRRData, c.Session(), 0); re.Service != cip.ServiceLargeForwardOpen {
		t.Errorf("Large: service %s", re.Service)
	}

	// An I/O path with a key, configuration data, a network segment and
	// a route is the I/O path; another connection point is not.
	fo := func(path cip.Path) cip.ForwardOpen {
		return cip.ForwardOpen{TOConnID: NewConnectionID(), Triad: c.NewTriad(), OTRPI: 10000, TORPI: 10000,
			OTParams:  cip.NetworkParams{Type: cip.ConnectionPointToPoint, Size: 36},
			TOParams:  cip.NetworkParams{Type: cip.ConnectionPointToPoint, Size: 34},
			Transport: cip.NewTransportTrigger(1, cip.TriggerCyclic, false), Path: path}
	}
	route := cip.Path{cip.PortSegment{Port: 1, Link: []byte{0}}}
	dressed := slices.Concat(route, cip.Path{cip.KeySegment{VendorID: 1}, cip.NetworkSegment{Subtype: cip.NetworkProductionInhibit, Data: []byte{1}}}, ioPath,
		cip.Path{cip.DataSegment{Data: []byte{1, 2}}})
	m.reset()
	if _, _, err := c.ForwardOpen(ctx, fo(dressed)); errors.Is(err, ethernetip.ErrRefused) {
		t.Errorf("dressed I/O path refused: %v", err)
	}
	if _, _, events := m.snapshot(); len(events) != 0 {
		t.Errorf("dressed I/O path: %v", events)
	}
	m.reset()
	other := slices.Clone(ioPath)
	other[3] = cip.ConnectionPointSegment(101)
	_, _, err = c.ForwardOpen(ctx, fo(other))
	checkRefused(t, m, "other connection point", err, ListConnections, encap.CommandSendRRData, c.Session(), 0)
	_, _, err = c.ForwardOpen(ctx, fo(ioPath[:3]))
	checkRefused(t, m, "shorter path", err, ListConnections, encap.CommandSendRRData, c.Session(), 0)
	sym := cip.Path{cip.SymbolSegment{Name: "Tag"}}
	_, _, err = c.ForwardOpen(ctx, fo(sym))
	checkRefused(t, m, "symbolic path", err, ListConnections, encap.CommandSendRRData, c.Session(), 0)

	// Carried in an Unconnected_Send (DoRoute) or a Multiple Service
	// Packet, and on a Class 3 connection.
	foReq := func(f cip.ForwardOpen) cip.Request {
		data, err := f.Encode()
		if err != nil {
			t.Fatal(err)
		}
		return cip.Request{Service: f.Service(), Path: cip.ConnectionManagerPath(), Data: data}
	}
	_, err = c.DoRoute(ctx, foReq(fo(other)), route)
	checkRefused(t, m, "DoRoute", err, ListConnections, encap.CommandSendRRData, c.Session(), 0)
	data, err := cip.EncodeMultipleService([]cip.Request{foReq(fo(other))})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Do(ctx, cip.Request{Service: cip.ServiceMultipleServicePacket, Path: cip.MessageRouterPath(), Data: data})
	checkRefused(t, m, "Multiple Service Packet", err, ListConnections, encap.CommandSendRRData, c.Session(), 0)
	cn, err := c.OpenConnection(ctx, ConnectionOptions{})
	if err != nil {
		t.Fatal(err)
	}
	m.reset()
	_, err = cn.Do(ctx, foReq(fo(other)))
	checkRefused(t, m, "Conn.Do", err, ListConnections, encap.CommandSendUnitData, c.Session(), cn.Info().OTConnID)
	_ = cn.Shutdown(ctx)
	m.reset()

	// What cannot be checked is refused.
	for name, req := range map[string]cip.Request{
		"Forward_Open garbage":            {Service: cip.ServiceForwardOpen, Path: cip.ConnectionManagerPath(), Data: []byte{1}},
		"Large_Forward_Open garbage":      {Service: cip.ServiceLargeForwardOpen, Path: cip.ConnectionManagerPath(), Data: []byte{1}},
		"Multiple Service Packet garbage": {Service: cip.ServiceMultipleServicePacket, Path: cip.MessageRouterPath(), Data: []byte{9}},
		"Unconnected_Send garbage":        {Service: cip.ServiceUnconnectedSend, Path: cip.ConnectionManagerPath(), Data: []byte{9}},
		"embedded garbage":                {Service: cip.ServiceMultipleServicePacket, Path: cip.MessageRouterPath(), Data: []byte{1, 0, 4, 0, 0x0E}},
	} {
		_, err := c.Do(ctx, req)
		if re := checkRefused(t, m, name, err, ListConnections, encap.CommandSendRRData, c.Session(), 0); re.Err == nil {
			t.Errorf("%s: no reason", name)
		}
	}
	deep := cip.Request{Service: cip.ServiceGetAttributeSingle, Path: cip.AttributePath(cip.ClassIdentity, 1, 1)}
	for range maxCarried + 1 {
		data, err := cip.EncodeMultipleService([]cip.Request{deep})
		if err != nil {
			t.Fatal(err)
		}
		deep = cip.Request{Service: cip.ServiceMultipleServicePacket, Path: cip.MessageRouterPath(), Data: data}
	}
	_, err = c.Do(ctx, deep)
	checkRefused(t, m, "too deep", err, ListConnections, encap.CommandSendRRData, c.Session(), 0)

	// Other requests and Forward_Close are not checked.
	if _, err := c.Identity(ctx); err != nil {
		t.Errorf("Identity: %v", err)
	}
	mu.Lock()
	for _, p := range opened {
		if !slices.Equal(applicationPath(p), applicationPath(ioPath)) && !slices.Equal(applicationPath(p), cip.MessageRouterPath()) {
			t.Errorf("a refused connection reached the target: %v", p)
		}
	}
	mu.Unlock()

	// None allowed.
	c2 := dialT(t, addr, WithAllowedConnections())
	if _, err := c2.OpenConnection(ctx, ConnectionOptions{}); !errors.Is(err, ethernetip.ErrRefused) {
		t.Errorf("empty list: %v", err)
	}
	// A path that addresses nothing is not an option.
	for _, p := range []cip.Path{nil, route, {cip.KeySegment{}, cip.DataSegment{Data: []byte{1, 2}}}} {
		if _, err := New("127.0.0.1", WithAllowedConnections(ioPath, p)); !errors.Is(err, ethernetip.ErrInvalidOption) {
			t.Errorf("%v: %v", p, err)
		}
	}
}

// TestAllowedServicesAndConnections: with both lists, the service is
// checked first, and a Forward_Open allowed as a service is still checked
// as a connection; refusals of WithAllowedServices are RefusedErrors with
// an event.
func TestAllowedServicesAndConnections(t *testing.T) {
	_, addr := startServer(t)
	ctx := ctxT(t)
	m := &sentRecorder{}
	c := dialT(t, addr, WithMetrics(m), WithSecurityEvents(m.event),
		WithAllowedServices(cip.ServiceForwardOpen, cip.ServiceForwardClose, cip.ServiceGetAttributesAll),
		WithAllowedConnections(cip.ObjectPath(cip.ClassIdentity, 1)))
	m.reset()
	_, err := c.OpenConnection(ctx, ConnectionOptions{})
	checkRefused(t, m, "Message Router", err, ListConnections, encap.CommandSendRRData, c.Session(), 0)
	_, err = c.OpenConnection(ctx, ConnectionOptions{Large: true})
	re := checkRefused(t, m, "Large_Forward_Open", err, ListServices, encap.CommandSendRRData, c.Session(), 0)
	if re.Service != cip.ServiceLargeForwardOpen || re.Error() != "ethernetip: refused: service 0x5B (Large_Forward_Open) is not among WithAllowedServices" {
		t.Errorf("refusal %+v: %q", re, re.Error())
	}
	_, err = c.GetAttributeSingle(ctx, cip.ClassIdentity, 1, 1)
	checkRefused(t, m, "Get_Attribute_Single", err, ListServices, encap.CommandSendRRData, c.Session(), 0)
	// Too deep for the services: refused by them.
	deep := cip.Request{Service: cip.ServiceForwardOpen, Path: cip.ConnectionManagerPath()}
	for range maxCarried + 1 {
		data, err := cip.EncodeMultipleService([]cip.Request{deep})
		if err != nil {
			t.Fatal(err)
		}
		deep = cip.Request{Service: cip.ServiceMultipleServicePacket, Path: cip.MessageRouterPath(), Data: data}
	}
	c2 := dialT(t, addr, WithSecurityEvents(m.event), WithAllowedServices(cip.ServiceMultipleServicePacket, cip.ServiceForwardOpen))
	m.reset()
	_, err = c2.Do(ctx, deep)
	if re := checkRefused(t, m, "too deep", err, ListServices, encap.CommandSendRRData, c2.Session(), 0); re.Service != 0 {
		t.Errorf("too deep: service %s", re.Service)
	}
}

// TestSecurityEventsHook: an event hook that panics changes no outcome;
// one that ends its goroutine ends the caller's after nothing was sent,
// and the client goes on.
func TestSecurityEventsHook(t *testing.T) {
	_, addr := startServer(t)
	ctx := ctxT(t)
	var mode atomic.Int32 // 1 panic, 2 Goexit
	m := &sentRecorder{}
	c := dialT(t, addr, WithMetrics(m), WithAllowedServices(cip.ServiceGetAttributesAll), WithSecurityEvents(func(SecurityEvent) {
		switch mode.Load() {
		case 1:
			panic("hook")
		case 2:
			runtime.Goexit()
		}
	}))
	m.reset()
	mode.Store(1)
	if _, err := c.GetAttributeSingle(ctx, cip.ClassIdentity, 1, 1); !errors.Is(err, ethernetip.ErrRefused) {
		t.Errorf("panicking hook: %v", err)
	}
	mode.Store(2)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = c.GetAttributeSingle(ctx, cip.ClassIdentity, 1, 1)
		t.Error("the caller went on after Goexit")
	}()
	<-done
	if sent, requests, _ := m.snapshot(); len(sent) != 0 || requests != 0 {
		t.Errorf("sent %v, %d requests", sent, requests)
	}
	mode.Store(0)
	if _, err := c.Identity(ctx); err != nil {
		t.Errorf("after the hooks: %v", err)
	}
}

// TestRefusalNames: the names of the lists and kinds, and an error with a
// reason.
func TestRefusalNames(t *testing.T) {
	for l, want := range map[AllowList]string{ListCommands: "WithAllowedCommands", ListServices: "WithAllowedServices",
		ListConnections: "WithAllowedConnections", 9: "AllowList(9)"} {
		if l.String() != want {
			t.Errorf("%d: %s", uint8(l), l)
		}
	}
	if EventRefused.String() != "refused" || EventHandshakeFailed.String() != "handshake-failed" || SecurityEventKind(9).String() != "SecurityEventKind(9)" {
		t.Error(EventRefused, SecurityEventKind(9))
	}
	cause := errors.New("cause")
	e := &RefusedError{reason: "thing", Err: cause}
	if e.Error() != "ethernetip: refused: thing: cause" || !errors.Is(e, cause) || !errors.Is(e, ethernetip.ErrRefused) || errors.Is(e, ethernetip.ErrClosed) {
		t.Errorf("%v", e)
	}
}

// TestPermittedAllocations: with no allow-list, and with lists that allow
// the request, the check allocates nothing.
func TestPermittedAllocations(t *testing.T) {
	req := cip.Request{Service: cip.ServiceGetAttributeSingle, Path: cip.AttributePath(cip.ClassIdentity, 1, 1)}
	for name, opts := range map[string][]Option{
		"unset":   nil,
		"allowed": {WithAllowedCommands(encap.CommandSendRRData), WithAllowedServices(cip.ServiceGetAttributeSingle)},
	} {
		c, err := New("127.0.0.1", opts...)
		if err != nil {
			t.Fatal(err)
		}
		var perr error
		if n := testing.AllocsPerRun(100, func() { perr = c.permitted(encap.CommandSendRRData, req, 0) }); n != 0 || perr != nil {
			t.Errorf("%s: %v allocations, %v (%s)", name, n, perr, runtime.Version())
		}
	}
}
