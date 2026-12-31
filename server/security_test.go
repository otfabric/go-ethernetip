// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/encap"
	"github.com/otfabric/go-ethernetip/implicit"
	"github.com/otfabric/go-ethernetip/internal/testenv"
)

// errRefuseAll is the refusal of the test authorizers.
var errRefuseAll = errors.New("refused by test")

// recAuth is an Authorizer that records every operation it is asked
// about and decides with decide (refuses everything when nil).
type recAuth struct {
	mu     sync.Mutex
	ops    []Operation
	decide func(Operation) error
}

func (a *recAuth) authorize(_ context.Context, op Operation) error {
	a.mu.Lock()
	a.ops = append(a.ops, op)
	f := a.decide
	a.mu.Unlock()
	if f == nil {
		return errRefuseAll
	}
	return f(op)
}

func (a *recAuth) set(f func(Operation) error) {
	a.mu.Lock()
	a.decide = f
	a.mu.Unlock()
}

func (a *recAuth) all() []Operation {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.ops)
}

func (a *recAuth) count(k OperationKind) int {
	n := 0
	for _, op := range a.all() {
		if op.Kind == k {
			n++
		}
	}
	return n
}

// allowKinds allows the operations of the kinds given, refuses the rest.
func allowKinds(kinds ...OperationKind) func(Operation) error {
	return func(op Operation) error {
		if slices.Contains(kinds, op.Kind) {
			return nil
		}
		return errRefuseAll
	}
}

// recEvents records the security events.
type recEvents struct {
	mu sync.Mutex
	ev []SecurityEvent
}

func (r *recEvents) add(e SecurityEvent) {
	r.mu.Lock()
	r.ev = append(r.ev, e)
	r.mu.Unlock()
}

func (r *recEvents) of(k SecurityEventKind) []SecurityEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []SecurityEvent
	for _, e := range r.ev {
		if e.Kind == k {
			out = append(out, e)
		}
	}
	return out
}

// effects counts what the application's code of a test server is asked to
// do, so that a refusal can be shown to reach none of it.
type effects struct {
	served, symbols, resets, writes atomic.Int32
}

// effectServer starts an I/O server whose application code counts in e: a
// counting object of class 0x70, a symbol handler, a reset handler and the
// OnWrite of the output and configuration assemblies.
func effectServer(t *testing.T, e *effects, opts ...Option) *Server {
	t.Helper()
	opts = append(opts, WithResetHandler(func(uint8) cip.GeneralStatus { e.resets.Add(1); return cip.StatusSuccess }))
	s := startUDPServerWith(t, func(s *Server) { addAssemblies(t, s) }, opts...)
	o := NewObject(0x70, 1)
	o.AddInstance(1).SetAttribute(1, Attribute{Get: func() []byte { e.served.Add(1); return []byte{1} },
		Set: func([]byte) cip.GeneralStatus { e.served.Add(1); return cip.StatusSuccess }, InGetAll: true})
	o.HandleService(0x4B, func(context.Context, *Request) cip.Response { e.served.Add(1); return cip.Response{} })
	s.RegisterObject(o)
	s.HandleSymbols(symbolFunc(func(context.Context, *Request) cip.Response { e.symbols.Add(1); return cip.Response{} }))
	s.Assembly(asmOut).OnWrite(func([]byte, bool) { e.writes.Add(1) })
	s.Assembly(asmCfg).OnWrite(func([]byte, bool) { e.writes.Add(1) })
	return s
}

func (e *effects) none(t *testing.T, s *Server) {
	t.Helper()
	if n := e.served.Load() + e.symbols.Load() + e.resets.Load() + e.writes.Load(); n != 0 {
		t.Errorf("effects reached: served %d, symbols %d, resets %d, writes %d", e.served.Load(), e.symbols.Load(), e.resets.Load(), e.writes.Load())
	}
	if n := len(s.Connections()); n != 0 {
		t.Errorf("%d connections opened", n)
	}
	s.mu.Lock()
	ttl, inact := s.ttl, s.inactivity
	s.mu.Unlock()
	if ttl != 1 || inact != 120*time.Second {
		t.Errorf("TCP/IP attributes changed: TTL %d, inactivity %v", ttl, inact)
	}
}

// sendRequest sends req without waiting for the reply.
func (p *peer) sendRequest(req cip.Request) {
	p.t.Helper()
	b, err := req.Encode()
	if err != nil {
		p.t.Fatal(err)
	}
	data, err := encap.RRData{Items: []encap.Item{{Type: encap.ItemNullAddress}, {Type: encap.ItemUnconnectedData, Data: b}}}.Encode()
	if err != nil {
		p.t.Fatal(err)
	}
	p.send(encap.CommandSendRRData, p.handle, data)
}

// foRequest is the explicit request of a Forward_Open.
func foRequest(t testing.TB, fo cip.ForwardOpen) cip.Request {
	t.Helper()
	data, err := fo.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return cip.Request{Service: fo.Service(), Path: cip.ConnectionManagerPath(), Data: data}
}

// fcRequest is the explicit request of a Forward_Close.
func fcRequest(t testing.TB, triad cip.Triad, path cip.Path) cip.Request {
	t.Helper()
	data, err := cip.ForwardClose{PriorityTick: 10, TimeoutTicks: 10, Triad: triad, Path: path}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return cip.Request{Service: cip.ServiceForwardClose, Path: cip.ConnectionManagerPath(), Data: data}
}

// usRequest is an Unconnected_Send to the local slot carrying req.
func usRequest(t testing.TB, req cip.Request) cip.Request {
	t.Helper()
	data, err := cip.UnconnectedSend{PriorityTick: 10, TimeoutTicks: 10, Request: req, Route: cip.Path{cip.PortSegment{Port: 1, Link: []byte{0}}}}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return cip.Request{Service: cip.ServiceUnconnectedSend, Path: cip.ConnectionManagerPath(), Data: data}
}

// mspRequest is a Multiple Service Packet of reqs.
func mspRequest(t testing.TB, reqs ...cip.Request) cip.Request {
	t.Helper()
	data, err := cip.EncodeMultipleService(reqs)
	if err != nil {
		t.Fatal(err)
	}
	return cip.Request{Service: cip.ServiceMultipleServicePacket, Path: cip.MessageRouterPath(), Data: data}
}

var explicitTestPath = cip.Path{cip.ClassSegment(cip.ClassMessageRouter), cip.InstanceSegment(1)}

// class3 is a Class 3 Forward_Open whose connection does not time out
// within a test.
func class3() cip.ForwardOpen {
	fo := fwdOpen(3, cip.TriggerApplication, explicitTestPath)
	fo.OTRPI, fo.TORPI = 1_000_000, 1_000_000
	return fo
}

// inputOnly is a Forward_Open of the input-only connection point.
func inputOnly() cip.ForwardOpen {
	fo := fwdOpen(1, cip.TriggerCyclic, ioPath(0, asmInputOnly, asmIn))
	fo.OTParams.Size = 2
	return fo
}

// TestAuthorizerRefusesEverything: an Authorizer that refuses every
// operation: no TCP connection is served and no UDP discovery answered;
// with connections allowed, no encapsulation command of the whole 16-bit
// range succeeds and no session is registered; with sessions allowed too,
// every CIP service on every class the server has (and on a symbol path)
// is answered with privilege violation and reaches nothing, a valid
// Forward_Open of each kind opens nothing, a Forward_Close closes nothing,
// and the services carried by a Multiple Service Packet or an
// Unconnected_Send are refused when their carriers are allowed.
func TestAuthorizerRefusesEverything(t *testing.T) {
	a := &recAuth{}
	var e effects
	s := effectServer(t, &e, WithAuthorizer(a.authorize))

	// Everything refused: the connection is closed unanswered.
	p := dialPeer(t, s)
	p.send(encap.CommandRegisterSession, 0, encap.Register{ProtocolVersion: 1}.Encode())
	p.expectClosed()
	if a.count(OpConnection) != 1 || a.count(OpRegisterSession) != 0 {
		t.Fatalf("decisions: %+v", a.all())
	}
	u, err := net.DialUDP("udp4", nil, s.UDPAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = u.Close() }()
	for _, cmd := range []encap.Command{encap.CommandListIdentity, encap.CommandListServices, encap.CommandListInterfaces} {
		b, _ := encap.Packet{Header: encap.Header{Command: cmd}}.Encode()
		_, _ = u.Write(b)
		_ = u.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		if n, err := u.Read(make([]byte, 600)); err == nil {
			t.Errorf("UDP %s answered (%d octets)", cmd, n)
		}
	}
	waitFor(t, "UDP decisions", func() bool { return a.count(OpDiscovery) == 3 })

	// Connections allowed: no command succeeds.
	a.set(allowKinds(OpConnection))
	p = dialPeer(t, s)
	for cmd := range 0x10000 {
		for _, session := range []uint32{0, 1} {
			h := p.send(encap.Command(cmd), session, nil)
			if encap.Command(cmd) == encap.CommandNOP {
				continue
			}
			r := p.recv()
			if r.Context != h.Context || r.Status == encap.StatusSuccess {
				t.Fatalf("command 0x%04X session %d: status %s", cmd, session, r.Status)
			}
		}
	}
	// A RegisterSession that passes the protocol's checks is refused with
	// the answer of a full table; discovery with invalid command.
	r := p.roundTrip(encap.CommandRegisterSession, 0, encap.Register{ProtocolVersion: 1}.Encode())
	if r.Status != encap.StatusInsufficientMemory || r.Session != 0 || s.Sessions() != 0 {
		t.Errorf("RegisterSession refused: status %s session %d, %d sessions", r.Status, r.Session, s.Sessions())
	}
	for _, cmd := range []encap.Command{encap.CommandListIdentity, encap.CommandListServices, encap.CommandListInterfaces} {
		if r := p.roundTrip(cmd, 0, nil); r.Status != encap.StatusInvalidCommand || len(r.Data) != 0 {
			t.Errorf("%s refused: status %s, %d octets", cmd, r.Status, len(r.Data))
		}
	}

	// Sessions allowed: every service on every class is refused.
	a.set(allowKinds(OpConnection, OpRegisterSession))
	p = dialPeer(t, s)
	p.register()
	classes := s.Classes()
	if len(classes) < 8 {
		t.Fatalf("classes %v", classes)
	}
	paths := []cip.Path{{cip.SymbolSegment{Name: "tag"}}}
	for _, c := range classes {
		for _, inst := range []uint32{0, 1, asmOut, asmCfg} {
			paths = append(paths, cip.AttributePath(c, inst, 3), cip.ObjectPath(c, inst))
		}
	}
	for _, path := range paths {
		for svc := range cip.Service(0x80) {
			req := cip.Request{Service: svc, Path: path, Data: make([]byte, asmSize)}
			r := p.do(req)
			c, _ := path.Class()
			inst, _ := path.Instance()
			if c == cip.ClassConnectionManager && inst == 1 && s.cm.decides(svc) {
				// Decoded before it is decided: a malformed one is
				// refused as such.
				if r.OK() {
					t.Fatalf("service 0x%02X on %v: success", uint8(svc), path)
				}
				continue
			}
			if r.Status != cip.StatusPrivilegeViolation {
				t.Fatalf("service 0x%02X on %v: %s", uint8(svc), path, r.Status)
			}
		}
	}
	// Valid Forward_Opens of every kind, plain and large.
	mc := inputOnly()
	mc.TOParams.Type = cip.ConnectionMulticast
	lo := fwdOpen(1, cip.TriggerCyclic, ioPath(0, asmListenOnly, asmIn))
	lo.OTParams.Size = 2
	lo.TOParams.Type = cip.ConnectionMulticast
	large := fwdOpen(1, cip.TriggerCyclic, ioPath(asmCfg, asmOut, asmIn))
	large.Large = true
	large.Path = append(large.Path, cip.DataSegment{Data: make([]byte, cfgSize)})
	for _, fo := range []cip.ForwardOpen{
		class3(),
		fwdOpen(1, cip.TriggerCyclic, ioPath(asmCfg, asmOut, asmIn)),
		fwdOpen(0, cip.TriggerCyclic, ioPath(0, asmOut, asmIn)),
		inputOnly(),
		mc, lo, large,
	} {
		r, _ := p.open(fo)
		if r.Status != cip.StatusPrivilegeViolation {
			t.Errorf("Forward_Open %v: %s", fo.Path, r.Status)
		}
		if fc, err := cip.DecodeConnectionFailure(r.Data); err != nil || fc.Triad != fo.Triad {
			t.Errorf("refused Forward_Open's triad: %+v %v", fc, err)
		}
		// Within an Unconnected_Send, as Logix originators send it.
		if r := p.do(usRequest(t, foRequest(t, fo))); r.Status != cip.StatusPrivilegeViolation {
			t.Errorf("Unconnected_Send of the Unconnected_Send refused: %s", r.Status)
		}
	}
	e.none(t, s)

	// Carriers allowed, what they carry refused.
	a.set(func(op Operation) error {
		if op.Kind == OpConnection || op.Kind == OpRegisterSession || op.Kind == OpRequest &&
			(op.Request.Service == cip.ServiceMultipleServicePacket || op.Request.Service == cip.ServiceUnconnectedSend) {
			return nil
		}
		return errRefuseAll
	})
	inner := []cip.Request{
		{Service: cip.ServiceSetAttributeSingle, Path: cip.AttributePath(cip.ClassTCPIPInterface, 1, 8), Data: []byte{9}},
		{Service: cip.ServiceGetAttributeSingle, Path: cip.AttributePath(0x70, 1, 1)},
		{Service: cip.ServiceReset, Path: cip.ObjectPath(cip.ClassIdentity, 1)},
		{Service: cip.ServiceSetAttributeSingle, Path: cip.AttributePath(cip.ClassAssembly, asmOut, 3), Data: make([]byte, asmSize)},
		{Service: 0x4D, Path: cip.Path{cip.SymbolSegment{Name: "tag"}}, Data: []byte{0xC1, 0, 1, 0, 1}},
		foRequest(t, fwdOpen(1, cip.TriggerCyclic, ioPath(asmCfg, asmOut, asmIn))),
		usRequest(t, cip.Request{Service: cip.ServiceSetAttributeSingle, Path: cip.AttributePath(cip.ClassTCPIPInterface, 1, 13), Data: []byte{0, 0}}),
	}
	resp := p.do(mspRequest(t, inner...))
	if resp.Status != cip.StatusEmbeddedServiceError {
		t.Fatalf("Multiple Service Packet: %s", resp.Status)
	}
	parts, err := cip.SplitMultiple(resp.Data)
	if err != nil || len(parts) != len(inner) {
		t.Fatalf("embedded responses %d %v", len(parts), err)
	}
	for i, b := range parts {
		// The Unconnected_Send is allowed; what it carries is not.
		if r, err := cip.DecodeResponse(b); err != nil || r.Status != cip.StatusPrivilegeViolation {
			t.Errorf("embedded %v: %s %v", inner[i].Service, r.Status, err)
		}
	}
	for _, req := range inner {
		if r := p.do(usRequest(t, req)); req.Service == cip.ServiceUnconnectedSend && r.OK() ||
			req.Service != cip.ServiceUnconnectedSend && r.Status != cip.StatusPrivilegeViolation {
			t.Errorf("Unconnected_Send of %v: %s", req.Service, r.Status)
		}
	}
	e.none(t, s)
	// The decisions of carried requests name their carriers.
	var sawMSP, sawUS, sawBoth bool
	for _, op := range a.all() {
		switch {
		case slices.Equal(op.Via, []cip.Service{cip.ServiceMultipleServicePacket}):
			sawMSP = true
		case slices.Equal(op.Via, []cip.Service{cip.ServiceUnconnectedSend}):
			sawUS = true
		case slices.Equal(op.Via, []cip.Service{cip.ServiceMultipleServicePacket, cip.ServiceUnconnectedSend}):
			sawBoth = true
		}
	}
	if !sawMSP || !sawUS || !sawBoth {
		t.Errorf("Via seen: MSP %v, Unconnected_Send %v, both %v", sawMSP, sawUS, sawBoth)
	}
}

// TestAuthorizerConnectedAndClose: requests on a Class 3 connection and a
// Forward_Close are decided; refused, the request reaches nothing and the
// connection stays open.
func TestAuthorizerConnectedAndClose(t *testing.T) {
	a := &recAuth{}
	a.set(func(Operation) error { return nil })
	var e effects
	s := effectServer(t, &e, WithAuthorizer(a.authorize))
	p := dialPeer(t, s)
	p.register()
	fo := class3()
	reply, _ := p.mustOpen(fo)
	a.set(allowKinds(OpConnection, OpRegisterSession))
	for seq, req := range []cip.Request{
		{Service: cip.ServiceGetAttributeSingle, Path: cip.AttributePath(0x70, 1, 1)},
		mspRequest(t, cip.Request{Service: cip.ServiceGetAttributeSingle, Path: cip.AttributePath(0x70, 1, 1)}),
	} {
		_, _, r := connectedResponse(t, p.unitData(reply.OTConnID, uint16(seq+1), req))
		if r.Status != cip.StatusPrivilegeViolation {
			t.Errorf("connected %v: %s", req.Service, r.Status)
		}
	}
	ops := a.all()
	last := ops[len(ops)-1]
	if !last.Connected || last.ConnID != reply.OTConnID || last.Command != encap.CommandSendUnitData {
		t.Errorf("connected decision %+v", last)
	}
	if r := p.close(fo.Triad, fo.Path); r.Status != cip.StatusPrivilegeViolation {
		t.Errorf("Forward_Close refused: %s", r.Status)
	}
	if len(s.Connections()) != 1 {
		t.Fatal("refused Forward_Close closed the connection")
	}
	ops = a.all()
	if last := ops[len(ops)-1]; last.Kind != OpForwardClose || last.Connection.OTConnID != reply.OTConnID {
		t.Errorf("Forward_Close decision %+v", last)
	}
	if e.served.Load() != 0 {
		t.Error("refused connected request reached the object")
	}
	// A Forward_Open handler the application set through HandleService
	// replaces the Connection Manager's: its requests are decided as
	// requests.
	var replaced atomic.Int32
	s.Object(cip.ClassConnectionManager).(interface {
		HandleService(cip.Service, ServiceFunc)
	}).HandleService(cip.ServiceForwardOpen, func(context.Context, *Request) cip.Response { replaced.Add(1); return cip.Response{} })
	if r, _ := p.open(inputOnly()); r.Status != cip.StatusPrivilegeViolation || replaced.Load() != 0 {
		t.Errorf("refused Forward_Open after HandleService: %s, handler called %d times", r.Status, replaced.Load())
	}
	ops = a.all()
	if last := ops[len(ops)-1]; last.Kind != OpRequest || last.Request.Service != cip.ServiceForwardOpen {
		t.Errorf("decision of a replaced Forward_Open %+v", last)
	}
	a.set(allowKinds(OpConnection, OpRegisterSession, OpRequest))
	if r, _ := p.open(inputOnly()); !r.OK() || replaced.Load() != 1 {
		t.Errorf("allowed Forward_Open after HandleService: %s, handler called %d times", r.Status, replaced.Load())
	}
}

// TestAuthorizerOperations: what each class of operation describes, and
// that changing the description changes nothing.
func TestAuthorizerOperations(t *testing.T) {
	a := &recAuth{}
	a.set(func(op Operation) error {
		// A description: scribbling over it changes nothing.
		for i := range op.Request.Data {
			op.Request.Data[i] = 0xEE
		}
		if op.Open != nil {
			for i := range op.Open.ConfigData {
				op.Open.ConfigData[i] = 0xEE
			}
		}
		return nil
	})
	s := startIOServer(t, WithAuthorizer(a.authorize))
	cfgData := make(chan []byte, 1)
	s.Assembly(asmCfg).OnWrite(func(d []byte, _ bool) { cfgData <- append([]byte(nil), d...) })
	p := dialPeer(t, s)
	p.roundTrip(encap.CommandListIdentity, 0, nil)
	handle := p.register()
	if r := p.set(cip.ClassTCPIPInterface, 1, 8, []byte{7}); !r.OK() || s.ttl != 7 {
		t.Fatalf("set TTL: %s, TTL %d", r.Status, s.ttl)
	}
	fo := fwdOpen(1, cip.TriggerCyclic, ioPath(asmCfg, asmOut, asmIn))
	fo.Path = append(fo.Path, cip.DataSegment{Data: []byte{1, 2, 3, 4}})
	sock := newIOSocket(t)
	reply, _ := p.mustOpen(fo, sock.sockaddrTO())
	if d := <-cfgData; string(d) != "\x01\x02\x03\x04" {
		t.Errorf("configuration data %x", d)
	}
	if r := p.close(fo.Triad, fo.Path); !r.OK() {
		t.Fatalf("Forward_Close: %s", r.Status)
	}
	ops := a.all()
	kinds := make([]OperationKind, len(ops))
	for i, op := range ops {
		kinds[i] = op.Kind
	}
	want := []OperationKind{OpConnection, OpDiscovery, OpRegisterSession, OpRequest, OpForwardOpen, OpForwardClose}
	if !slices.Equal(kinds, want) {
		t.Fatalf("decisions %v, want %v", kinds, want)
	}
	conn := ops[0].Peer.Conn
	for i, op := range ops {
		if op.Peer.Conn != conn || conn == 0 || op.Peer.Remote == nil || op.Peer.TLS != nil {
			t.Errorf("decision %d peer %+v", i, op.Peer)
		}
		if i > 0 && op.Packet != uint64(i) {
			t.Errorf("decision %d packet %d", i, op.Packet)
		}
	}
	if ops[1].Command != encap.CommandListIdentity || ops[2].Peer.Session != 0 || ops[3].Peer.Session != handle {
		t.Errorf("discovery %+v, register %+v, request %+v", ops[1], ops[2].Peer, ops[3].Peer)
	}
	if op := ops[3]; op.Class != cip.ClassTCPIPInterface || op.Instance != 1 || op.Attribute != 8 || !op.HasAttribute ||
		op.Request.Service != cip.ServiceSetAttributeSingle || op.Command != encap.CommandSendRRData || op.Via != nil {
		t.Errorf("request %+v", op)
	}
	op := ops[4]
	if o := op.Open; o == nil || o.Class != 1 || o.Ownership != OwnershipExclusive || o.Config != asmCfg || o.Consumed != asmOut ||
		o.Produced != asmIn || o.Multicast || o.ForwardOpen.Triad != fo.Triad || o.OTRPI != 10*time.Millisecond {
		t.Errorf("Forward_Open %+v", op.Open)
	}
	if op.Class != cip.ClassConnectionManager || op.Request.Service != cip.ServiceForwardOpen {
		t.Errorf("Forward_Open request %+v", op)
	}
	if op := ops[5]; op.Connection.OTConnID != reply.OTConnID || op.Connection.Serial != fo.Serial {
		t.Errorf("Forward_Close %+v", op.Connection)
	}

	// The kinds of connection.
	for _, tc := range []struct {
		fo   cip.ForwardOpen
		want Ownership
	}{
		{class3(), OwnershipExplicit},
		{inputOnly(), OwnershipInputOnly},
	} {
		p.mustOpen(tc.fo, sock.sockaddrTO())
		ops := a.all()
		if o := ops[len(ops)-1].Open; o == nil || o.Ownership != tc.want {
			t.Errorf("%v: %+v", tc.want, o)
		}
	}
	owner := fwdOpen(1, cip.TriggerCyclic, ioPath(0, asmOut, asmIn))
	owner.TOParams.Type = cip.ConnectionMulticast
	listen := fwdOpen(1, cip.TriggerCyclic, ioPath(0, asmListenOnly, asmIn))
	listen.OTParams.Size = 2
	listen.TOParams.Type = cip.ConnectionMulticast
	if r, _ := p.open(owner, sock.sockaddrTO()); r.OK() {
		if r, _ := p.open(listen, sock.sockaddrTO()); !r.OK() {
			t.Fatalf("listen-only: %s", r.Status)
		}
		ops := a.all()
		if o := ops[len(ops)-1].Open; o == nil || o.Ownership != OwnershipListenOnly || !o.Multicast {
			t.Errorf("listen-only %+v", o)
		}
	}
	for _, k := range []Ownership{OwnershipExplicit, OwnershipExclusive, OwnershipInputOnly, OwnershipListenOnly, 0} {
		if k.String() == "" {
			t.Error("empty name")
		}
	}
	for k := OpConnection; k <= OpForwardClose+1; k++ {
		if k.String() == "" {
			t.Error("empty name")
		}
	}
}

// TestAuthorizerRefusalError: a *RefusalError selects the answer.
func TestAuthorizerRefusalError(t *testing.T) {
	a := &recAuth{}
	s := startIOServer(t, WithAuthorizer(a.authorize))
	a.set(func(op Operation) error {
		switch op.Kind {
		case OpConnection:
			return nil
		case OpDiscovery:
			return &RefusalError{Encap: encap.StatusIncorrectData}
		case OpRegisterSession:
			if op.Packet == 2 {
				return &RefusalError{Encap: encap.StatusInvalidCommand, Err: errRefuseAll}
			}
			return nil
		case OpForwardOpen:
			return &RefusalError{Status: cip.StatusConnectionFailure, Extended: []uint16{uint16(cip.ConnStatusOwnershipConflict)}}
		case OpRequest:
			if op.Class == cip.ClassConnectionManager {
				return nil
			}
			return &RefusalError{Status: cip.StatusServiceNotSupported}
		default:
			return &RefusalError{Status: cip.StatusServiceNotSupported}
		}
	})
	p := dialPeer(t, s)
	if r := p.roundTrip(encap.CommandListServices, 0, nil); r.Status != encap.StatusIncorrectData {
		t.Errorf("discovery: %s", r.Status)
	}
	if r := p.roundTrip(encap.CommandRegisterSession, 0, encap.Register{ProtocolVersion: 1}.Encode()); r.Status != encap.StatusInvalidCommand {
		t.Errorf("RegisterSession: %s", r.Status)
	}
	p.register()
	if r := p.get(cip.ClassIdentity, 1, 1); r.Status != cip.StatusServiceNotSupported {
		t.Errorf("request: %s", r.Status)
	}
	fo := fwdOpen(1, cip.TriggerCyclic, ioPath(0, asmOut, asmIn))
	r, _ := p.open(fo)
	if r.Status != cip.StatusConnectionFailure || connStatus(r) != cip.ConnStatusOwnershipConflict {
		t.Errorf("Forward_Open: %s %v", r.Status, r.Extended)
	}
	if n := cmCounter(t, p, 4); n != 1 {
		// The refusal counts among the other rejects.
		t.Errorf("other rejects %d", n)
	}
	for _, e := range []*RefusalError{{}, {Status: 1}, {Encap: 1, Err: errRefuseAll}} {
		if e.Error() == "" || !errors.Is(&RefusalError{Err: errRefuseAll}, errRefuseAll) {
			t.Error("RefusalError")
		}
	}
}

// exitOrPanic ends the goroutine (runtime.Goexit) or panics.
func exitOrPanic(exit bool) {
	if exit {
		runtime.Goexit()
	}
	stopAbnormally()
}

// TestAuthorizerFailures: a decision that panics refuses with the default
// answer; one that calls runtime.Goexit refuses too: the packet in hand
// is not answered and the connection goes on. Neither reaches an effect.
func TestAuthorizerFailures(t *testing.T) {
	for _, exit := range []bool{false, true} {
		for _, kind := range []OperationKind{OpRegisterSession, OpDiscovery, OpRequest, OpForwardOpen, OpForwardClose} {
			t.Run(fmt.Sprintf("%v/exit=%v", kind, exit), func(t *testing.T) {
				a := &recAuth{}
				var fail atomic.Bool
				a.set(func(op Operation) error {
					if op.Kind == kind && fail.Load() {
						exitOrPanic(exit)
					}
					return nil
				})
				var e effects
				ev := &recEvents{}
				log := &recLogger{}
				s := effectServer(t, &e, WithAuthorizer(a.authorize), WithSecurityEvents(ev.add), WithLogger(log))
				p := dialPeer(t, s)
				if kind != OpRegisterSession {
					p.register()
				}
				fo := class3()
				if kind == OpForwardClose {
					p.mustOpen(fo)
				}
				fail.Store(true)
				var h encap.Header
				switch kind {
				case OpRegisterSession:
					h = p.send(encap.CommandRegisterSession, 0, encap.Register{ProtocolVersion: 1}.Encode())
				case OpDiscovery:
					h = p.send(encap.CommandListIdentity, 0, nil)
				case OpRequest:
					p.sendRequest(cip.Request{Service: cip.ServiceSetAttributeSingle, Path: cip.AttributePath(0x70, 1, 1), Data: []byte{1}})
				case OpForwardOpen:
					p.sendRequest(foRequest(t, fwdOpen(1, cip.TriggerCyclic, ioPath(asmCfg, asmOut, asmIn))))
				case OpForwardClose:
					p.sendRequest(fcRequest(t, fo.Triad, fo.Path))
				default:
				}
				if exit {
					p.expectSilence(300 * time.Millisecond)
					waitFor(t, "the exit reported", func() bool { return len(ev.of(EventCallbackExited)) == 1 })
				} else {
					r := p.recv()
					switch kind {
					case OpRegisterSession:
						if r.Status != encap.StatusInsufficientMemory || r.Context != h.Context {
							t.Errorf("RegisterSession: %s", r.Status)
						}
					case OpDiscovery:
						if r.Status != encap.StatusInvalidCommand {
							t.Errorf("ListIdentity: %s", r.Status)
						}
					default:
						rr, _ := encap.DecodeRRData(r.Data)
						it, _ := encap.Find(rr.Items, encap.ItemUnconnectedData)
						resp, err := cip.DecodeResponse(it.Data)
						if err != nil || resp.Status != cip.StatusPrivilegeViolation {
							t.Errorf("%v: %s %v", kind, resp.Status, err)
						}
					}
					if log.waitFailed(t, "Authorizer", 1) != 1 {
						t.Error("failure not logged")
					}
				}
				dec := ev.of(EventDecision)
				if !exit && (len(dec) == 0 || !errors.Is(dec[len(dec)-1].Err, ethernetip.ErrRefused)) {
					t.Errorf("decision events %+v", dec)
				}
				// The connection goes on.
				fail.Store(false)
				if kind == OpRegisterSession {
					p.register()
				}
				if r := p.get(cip.ClassIdentity, 1, 1); !r.OK() {
					t.Errorf("next request: %s", r.Status)
				}
				if e.served.Load() != 0 || e.writes.Load() != 0 {
					t.Error("effect reached")
				}
				want := 0
				if kind == OpForwardClose {
					want = 1
				}
				if n := len(s.Connections()); n != want {
					t.Errorf("%d connections", n)
				}
			})
		}
	}
}

// TestAuthorizerConnectionFailures: a decision about a connection that
// panics or ends its goroutine refuses it: the connection is closed and
// released.
func TestAuthorizerConnectionFailures(t *testing.T) {
	for _, exit := range []bool{false, true} {
		a := &recAuth{}
		a.set(func(Operation) error { exitOrPanic(exit); return nil })
		ev := &recEvents{}
		s := startServer(t, WithAuthorizer(a.authorize), WithSecurityEvents(ev.add))
		p := dialPeer(t, s)
		p.send(encap.CommandListIdentity, 0, nil)
		p.expectClosed()
		waitFor(t, "connection released", func() bool { return s.tcpConns() == 0 })
		if !exit {
			// The connection is closed before the event is reported.
			waitFor(t, "connection refused event", func() bool { return len(ev.of(EventConnectionRefused)) == 1 })
		}
	}
}

// TestAuthorizerLateAllow: a decision that allows after the connection
// ended (Disconnect) or the server closed refuses: nothing takes effect.
func TestAuthorizerLateAllow(t *testing.T) {
	for _, byClose := range []bool{false, true} {
		t.Run(fmt.Sprintf("close=%v", byClose), func(t *testing.T) {
			a := &recAuth{}
			asked := make(chan Operation, 1)
			release := make(chan struct{})
			a.set(func(op Operation) error {
				if op.Kind == OpRequest {
					asked <- op
					<-release
				}
				return nil
			})
			var e effects
			ev := &recEvents{}
			s, err := New(WithIOAddress("127.0.0.1:0"), WithAuthorizer(a.authorize), WithSecurityEvents(ev.add))
			if err != nil {
				t.Fatal(err)
			}
			addAssemblies(t, s)
			o := NewObject(0x70, 1)
			o.AddInstance(1).SetAttribute(1, Attribute{Get: func() []byte { return []byte{0} }, Set: func([]byte) cip.GeneralStatus { e.served.Add(1); return 0 }})
			s.RegisterObject(o)
			if err := s.Listen("127.0.0.1:0"); err != nil {
				t.Fatal(err)
			}
			go func() { _ = s.Serve() }()
			defer func() { _ = s.Close() }()
			p := dialPeer(t, s)
			p.register()
			p.sendRequest(cip.Request{Service: cip.ServiceSetAttributeSingle, Path: cip.AttributePath(0x70, 1, 1), Data: []byte{1}})
			op := <-asked
			closed := make(chan struct{})
			if byClose {
				go func() { _ = s.Close(); close(closed) }()
				waitFor(t, "close started", func() bool { return s.ctx.Err() != nil })
			} else {
				if !s.Disconnect(op.Peer.Conn) || s.Disconnect(op.Peer.Conn+100) {
					t.Fatal("Disconnect")
				}
				close(closed)
			}
			close(release)
			<-closed
			waitFor(t, "late decision", func() bool {
				for _, d := range ev.of(EventDecision) {
					if errors.Is(d.Err, ErrDecisionEnded) {
						return true
					}
				}
				return false
			})
			if e.served.Load() != 0 {
				t.Error("a late allow took effect")
			}
		})
	}
}

// TestAuthorizerBlocks: a decision that blocks holds its connection only:
// another connection is served meanwhile; the blocked request takes effect
// once allowed.
func TestAuthorizerBlocks(t *testing.T) {
	a := &recAuth{}
	release := make(chan struct{})
	var first atomic.Uint64
	a.set(func(op Operation) error {
		if op.Kind == OpRequest && first.CompareAndSwap(0, op.Peer.Conn) {
			<-release
		}
		return nil
	})
	s := startIOServer(t, WithAuthorizer(a.authorize))
	p1 := dialPeer(t, s)
	p1.register()
	p1.sendRequest(cip.Request{Service: cip.ServiceSetAttributeSingle, Path: cip.AttributePath(cip.ClassTCPIPInterface, 1, 8), Data: []byte{5}})
	waitFor(t, "decision pending", func() bool { return first.Load() != 0 })
	p2 := dialPeer(t, s)
	p2.register()
	if r := p2.get(cip.ClassTCPIPInterface, 1, 8); !r.OK() || r.Data[0] != 1 {
		t.Fatalf("other connection: %s %x", r.Status, r.Data)
	}
	if s.Sessions() != 2 {
		t.Errorf("%d sessions while blocked", s.Sessions())
	}
	close(release)
	if r := p1.recv(); r.Status != encap.StatusSuccess {
		t.Fatal(r.Status)
	}
	if r := p2.get(cip.ClassTCPIPInterface, 1, 8); r.Data[0] != 5 {
		t.Errorf("TTL after the allow: %x", r.Data)
	}
}

// TestAuthorizerUDPDiscovery: UDP discovery is decided; a refusal is not
// answered, an allow is, a panic or a Goexit refuses and the UDP socket
// goes on.
func TestAuthorizerUDPDiscovery(t *testing.T) {
	a := &recAuth{}
	var mode atomic.Int32 // 0 allow, 1 refuse, 2 panic, 3 Goexit
	a.set(func(op Operation) error {
		switch mode.Load() {
		case 1:
			return errRefuseAll
		case 2:
			exitOrPanic(false)
		case 3:
			exitOrPanic(true)
		}
		return nil
	})
	ev := &recEvents{}
	s := startUDPServer(t, WithAuthorizer(a.authorize), WithSecurityEvents(ev.add))
	u, err := net.DialUDP("udp4", nil, s.UDPAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = u.Close() }()
	// ask reports whether request i is answered: silence is 300 ms, an
	// answer that is due has the time a busy machine takes.
	ask := func(i int, wait time.Duration) bool {
		b, _ := encap.Packet{Header: encap.Header{Command: encap.CommandListIdentity, Context: [8]byte{7: byte(i)}}}.Encode()
		_, _ = u.Write(b)
		_ = u.SetReadDeadline(time.Now().Add(wait))
		buf := make([]byte, 600)
		n, err := u.Read(buf)
		if err != nil {
			return false
		}
		if r, err := encap.Decode(buf[:n]); err != nil || r.Context[7] != byte(i) {
			t.Errorf("request %d: answer %+v %v", i, r.Header, err)
		}
		return true
	}
	for i, m := range []int32{0, 1, 2, 3, 0} {
		mode.Store(m)
		wait := 300 * time.Millisecond
		if m == 0 {
			wait = 10 * time.Second
		}
		if got := ask(i, wait); got != (m == 0) {
			t.Errorf("mode %d: answered %v", m, got)
		}
	}
	if n := len(ev.of(EventCallbackExited)); n != 1 {
		t.Errorf("%d exits reported", n)
	}
	for _, d := range ev.of(EventDecision) {
		if d.Peer.Remote == nil || d.Peer.Conn != 0 || d.Command != encap.CommandListIdentity {
			t.Errorf("UDP decision %+v", d)
		}
	}
	// Malformed datagrams and other commands are reported.
	_, _ = u.Write([]byte{1, 2, 3})
	b, _ := encap.Packet{Header: encap.Header{Command: encap.CommandSendRRData}}.Encode()
	_, _ = u.Write(b)
	waitFor(t, "malformed datagrams", func() bool { return len(ev.of(EventMalformed)) == 2 })
}

// TestSecurityEvents: the events of real exchanges, with their keys.
func TestSecurityEvents(t *testing.T) {
	ev := &recEvents{}
	a := &recAuth{}
	a.set(func(op Operation) error {
		if op.Kind == OpRequest && op.Class == 0x70 {
			return errRefuseAll
		}
		return nil
	})
	s := startIOServer(t, WithSecurityEvents(ev.add), WithAuthorizer(a.authorize), WithMaxSessions(1), WithMaxConnections(1))
	p := dialPeer(t, s)
	h := p.register()
	waitFor(t, "opened", func() bool { return len(ev.of(EventConnectionOpened)) == 1 })
	conn := ev.of(EventConnectionOpened)[0].Peer.Conn
	if reg := ev.of(EventSessionRegistered); len(reg) != 1 || reg[0].Peer.Session != h || reg[0].Peer.Conn != conn {
		t.Errorf("registered %+v", reg)
	}
	// A second session on another connection: the table is full.
	p2 := dialPeer(t, s)
	if r := p2.roundTrip(encap.CommandRegisterSession, 0, encap.Register{ProtocolVersion: 1}.Encode()); r.Status != encap.StatusInsufficientMemory {
		t.Fatal(r.Status)
	}
	if l := ev.of(EventLimit); len(l) != 1 || l[0].Limit != LimitSessions || l[0].Peer.Conn == conn {
		t.Errorf("limit %+v", l)
	}
	if r := ev.of(EventSessionRefused); len(r) != 1 || r[0].EncapStatus != encap.StatusInsufficientMemory {
		t.Errorf("session refused %+v", r)
	}
	// Refused by the authorizer: a decision, keyed by connection and packet.
	if r := p.get(0x70, 1, 1); r.Status != cip.StatusPathDestinationUnknown {
		// Class 0x70 does not exist here: not asked.
		t.Errorf("unknown class: %s", r.Status)
	}
	o := NewObject(0x70, 1)
	o.AddInstance(1)
	s.RegisterObject(o)
	if r := p.get(0x70, 1, 1); r.Status != cip.StatusPrivilegeViolation {
		t.Errorf("refused: %s", r.Status)
	}
	dec := ev.of(EventDecision)
	last := dec[len(dec)-1]
	if last.Op != OpRequest || last.Class != 0x70 || last.Instance != 1 || last.Peer.Conn != conn || last.Packet != 3 ||
		!errors.Is(last.Err, errRefuseAll) || last.Service != cip.ServiceGetAttributeSingle {
		t.Errorf("decision %+v", last)
	}
	// Malformed input.
	if r := p.roundTrip(encap.CommandSendRRData, h+1, nil); r.Status != encap.StatusInvalidSessionHandle {
		t.Fatal(r.Status)
	}
	if r := p.roundTrip(0x0099, h, nil); r.Status != encap.StatusInvalidCommand {
		t.Fatal(r.Status)
	}
	if r, _ := p.rrData([]byte{0x0E}); r.OK() {
		t.Fatal("truncated request answered success")
	}
	if m := ev.of(EventMalformed); len(m) != 3 || m[0].EncapStatus != encap.StatusInvalidSessionHandle || m[1].Command != 0x0099 || m[2].Packet == 0 {
		t.Errorf("malformed %+v", m)
	}
	// Forward_Open refused by the Connection Manager, then opened and
	// closed; one more beyond WithMaxConnections.
	bad := fwdOpen(1, cip.TriggerCyclic, ioPath(0, asmOut, asmIn))
	bad.OTRPI = 1
	if r, _ := p.open(bad); r.OK() {
		t.Fatal("RPI accepted")
	}
	fo := class3()
	reply, _ := p.mustOpen(fo)
	if r, _ := p.open(class3()); connStatus(r) != cip.ConnStatusOutOfConnections {
		t.Fatalf("beyond the limit: %s %v", r.Status, r.Extended)
	}
	refused := ev.of(EventForwardOpenRefused)
	if len(refused) != 2 || refused[0].Extended[0] != uint16(cip.ConnStatusRPINotAcceptable) || refused[0].Connection.Serial != bad.Serial ||
		refused[1].Extended[0] != uint16(cip.ConnStatusOutOfConnections) || refused[0].Peer.Conn != conn {
		t.Errorf("refused %+v", refused)
	}
	if l := ev.of(EventLimit); len(l) != 2 || l[1].Limit != LimitConnections {
		t.Errorf("limits %+v", l)
	}
	if o := ev.of(EventCIPConnectionOpened); len(o) != 1 || o[0].Connection.OTConnID != reply.OTConnID || o[0].Peer.Session != h {
		t.Errorf("opened %+v", o)
	}
	if r := p.close(fo.Triad, fo.Path); !r.OK() {
		t.Fatal(r.Status)
	}
	if c := ev.of(EventCIPConnectionClosed); len(c) != 1 || c[0].Err != nil || c[0].Connection.OTConnID != reply.OTConnID || c[0].Peer.Conn != conn {
		t.Errorf("closed %+v", c)
	}
	// A Multiple Service Packet beyond its limit.
	reqs := make([]cip.Request, maxEmbedded+1)
	for i := range reqs {
		reqs[i] = cip.Request{Service: cip.ServiceGetAttributeSingle, Path: cip.Path{cip.ClassSegment(1)}}
	}
	big := mspRequest(t, reqs...)
	if r := s.multipleService(context.Background(), &Request{Request: big}); r.Status != cip.StatusResourceUnavailable {
		t.Fatal(r.Status)
	}
	if l := ev.of(EventLimit); len(l) != 3 || l[2].Limit != LimitEmbeddedServices {
		t.Errorf("limits %+v", l)
	}
	// A packet beyond WithMaxPacket ends the connection.
	hd := encap.Header{Command: encap.CommandSendRRData, Session: h, Length: 5000}
	b := make([]byte, encap.HeaderSize)
	binary.LittleEndian.PutUint16(b[0:], uint16(hd.Command))
	binary.LittleEndian.PutUint16(b[2:], hd.Length)
	binary.LittleEndian.PutUint32(b[4:], h)
	p.write(b)
	p.expectClosed()
	waitFor(t, "closed", func() bool { return len(ev.of(EventConnectionClosed)) >= 1 })
	if l := ev.of(EventLimit); len(l) != 4 || l[3].Limit != LimitPacketSize {
		t.Errorf("limits %+v", l)
	}
	for k := EventConnectionRefused; k <= EventCallbackExited+1; k++ {
		if k.String() == "" {
			t.Error("empty name")
		}
	}
	for l := LimitTCPConnections; l <= LimitSessionsPerSource+1; l++ {
		if l.String() == "" {
			t.Error("empty name")
		}
	}
}

// TestSecurityEventsTLS: a failed handshake, and the peer's verified
// certificate in the decisions and requests.
func TestSecurityEventsTLS(t *testing.T) {
	ev := &recEvents{}
	cert := selfSigned(t)
	leaf, _ := x509.ParseCertificate(cert.Certificate[0])
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	clientCert := selfSigned(t)
	clientLeaf, _ := x509.ParseCertificate(clientCert.Certificate[0])
	clientLeaf.ExtKeyUsage = nil
	cpool := x509.NewCertPool()
	cpool.AddCert(clientLeaf)
	a := &recAuth{}
	a.set(func(Operation) error { return nil })
	s := startServer(t, WithSecurityEvents(ev.add), WithAuthorizer(a.authorize), WithTLS(&tls.Config{Certificates: []tls.Certificate{cert},
		MinVersion: tls.VersionTLS12, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: cpool}))
	var peers []Peer
	var mu sync.Mutex
	s.HandleSymbols(symbolFunc(func(ctx context.Context, r *Request) cip.Response {
		pc, ok := PeerOf(ctx)
		mu.Lock()
		peers = append(peers, r.Peer)
		mu.Unlock()
		if !ok || pc.Conn != r.Peer.Conn {
			t.Errorf("PeerOf %+v %v", pc, ok)
		}
		return cip.Response{}
	}))
	plain := dialPeer(t, s)
	plain.write(make([]byte, 64))
	plain.expectClosed()
	waitFor(t, "handshake failure", func() bool { return len(ev.of(EventHandshakeFailed)) == 1 })
	// The failure is keyed by the connection the server numbered, and
	// carries the address and no TLS state.
	if hf := ev.of(EventHandshakeFailed)[0]; hf.Peer.Conn == 0 || hf.Peer.Remote == nil || hf.Peer.TLS != nil || hf.Err == nil {
		t.Errorf("handshake failure %+v", hf)
	}
	c, err := tls.Dial("tcp4", s.Addr().String(), &tls.Config{RootCAs: pool, ServerName: "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	p := &peer{t: t, c: c}
	p.register()
	if r := p.do(cip.Request{Service: 0x4C, Path: cip.Path{cip.SymbolSegment{Name: "x"}}}); !r.OK() {
		t.Fatal(r.Status)
	}
	mu.Lock()
	got := peers[0]
	mu.Unlock()
	if got.TLS == nil || got.Verified() || got.Conn == 0 {
		t.Errorf("peer without a client certificate: %+v", got)
	}
	if ops := a.all(); ops[0].Kind != OpConnection || ops[0].Peer.TLS == nil {
		t.Errorf("connection decision %+v", ops[0])
	}
	if _, ok := PeerOf(context.Background()); ok {
		t.Error("PeerOf a context without a request")
	}
	if (Peer{}).Verified() {
		t.Error("verified without TLS")
	}
}

// TestSecurityEventsPanic: an observer that panics changes nothing.
func TestSecurityEventsPanic(t *testing.T) {
	log := &recLogger{}
	s := startIOServer(t, WithSecurityEvents(func(SecurityEvent) { stopAbnormally() }), WithLogger(log))
	p := dialPeer(t, s)
	p.register()
	if r := p.set(cip.ClassTCPIPInterface, 1, 8, []byte{3}); !r.OK() {
		t.Fatal(r.Status)
	}
	if r := p.roundTrip(0x0099, p.handle, nil); r.Status != encap.StatusInvalidCommand {
		t.Fatal(r.Status)
	}
	reply, _ := p.mustOpen(class3())
	if len(s.Connections()) != 1 || reply.OTConnID == 0 {
		t.Fatal("connection not opened")
	}
	if log.waitFailed(t, "SecurityEvents", 3) < 3 {
		t.Errorf("%d failures logged", log.failed("SecurityEvents"))
	}
}

// TestDisconnectAndCloseConnection: the application ends the grants it
// gave.
func TestDisconnectAndCloseConnection(t *testing.T) {
	ev := &recEvents{}
	s := startIOServer(t, WithSecurityEvents(ev.add))
	p := dialPeer(t, s)
	p.register()
	fo := inputOnly()
	sock := newIOSocket(t)
	reply, _ := p.mustOpen(fo, sock.sockaddrTO())
	if _, ok := s.IOStats(reply.OTConnID); !ok {
		t.Error("IOStats of an open connection")
	}
	if _, ok := s.IOStats(reply.OTConnID + 1); ok {
		t.Error("IOStats of no connection")
	}
	if !s.CloseConnection(reply.OTConnID) || s.CloseConnection(reply.OTConnID) {
		t.Fatal("CloseConnection")
	}
	if c := ev.of(EventCIPConnectionClosed); len(c) != 1 || !errors.Is(c[0].Err, ethernetip.ErrClosed) {
		t.Errorf("closed %+v", c)
	}
	c3, _ := p.mustOpen(class3())
	conn := ev.of(EventConnectionOpened)[0].Peer.Conn
	if !s.Disconnect(conn) {
		t.Fatal("Disconnect")
	}
	p.expectClosed()
	waitFor(t, "closed", func() bool { return len(ev.of(EventConnectionClosed)) == 1 })
	if c := ev.of(EventConnectionClosed)[0]; c.Err != nil || c.Peer.Conn != conn {
		t.Errorf("closed %+v", c)
	}
	if c := ev.of(EventCIPConnectionClosed); len(c) != 2 || c[1].Connection.OTConnID != c3.OTConnID || !errors.Is(c[1].Err, ethernetip.ErrConnectionLost) {
		t.Errorf("Class 3 closed %+v", c)
	}
	if s.Sessions() != 0 || s.Disconnect(conn) {
		t.Error("session after Disconnect")
	}
}

// discardConn is a net.Conn whose writes succeed and go nowhere.
type discardConn struct{ net.Conn }

func (discardConn) Write(b []byte) (int, error)            { return len(b), nil }
func (discardConn) SetWriteDeadline(time.Time) error       { return nil }
func (discardConn) Close() error                           { return nil }
func (discardConn) RemoteAddr() net.Addr                   { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1} }
func (discardConn) LocalAddr() net.Addr                    { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 44818} }
func (discardConn) SetReadDeadline(time.Time) error        { return nil }
func (discardConn) SetDeadline(time.Time) error            { return nil }
func (discardConn) Read([]byte) (int, error)               { return 0, net.ErrClosed }
func (discardConn) String() string                         { return "discard" }
func (c discardConn) Unwrap() net.Conn                     { return c.Conn }
func (discardConn) SyscallConn() (any, error)              { return nil, errors.ErrUnsupported }
func (discardConn) CloseWrite() error                      { return nil }
func (discardConn) File() (any, error)                     { return nil, errors.ErrUnsupported }
func (discardConn) SetKeepAlive(bool) error                { return nil }
func (discardConn) SetLinger(int) error                    { return nil }
func (discardConn) SetNoDelay(bool) error                  { return nil }
func (discardConn) MultipathTCP() (bool, error)            { return false, nil }
func (discardConn) SetKeepAlivePeriod(time.Duration) error { return nil }

// explicitAllocs is what the server allocates to handle one SendRRData
// Get_Attribute_Single of the Identity object with nothing configured,
// with go1.27.4 darwin/arm64: 12 (14 with the race detector), both at
// v0.9.0 (9e50185) and with the decision points and security events added.
// Revisit with the Go version.
func explicitAllocs() float64 {
	if testenv.Race {
		return 14
	}
	return 12
}

// TestUnsetExplicitPathAllocations pins what the explicit request path
// allocates with no Authorizer, no security events and no metrics: the
// decision points and events cost nothing unset.
func TestUnsetExplicitPathAllocations(t *testing.T) {
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	ss := &session{s: s, conn: discardConn{}, remote: discardConn{}.RemoteAddr(), local: discardConn{}.LocalAddr(), id: 1, handle: 7}
	ss.ctx, ss.cancel = context.WithCancel(s.ctx)
	defer ss.cancel()
	msg, _ := cip.Request{Service: cip.ServiceGetAttributeSingle, Path: cip.AttributePath(cip.ClassIdentity, 1, 1)}.Encode()
	data, _ := encap.RRData{Items: []encap.Item{{Type: encap.ItemNullAddress}, {Type: encap.ItemUnconnectedData, Data: msg}}}.Encode()
	pkt := encap.Packet{Header: encap.Header{Command: encap.CommandSendRRData, Session: 7, Length: uint16(len(data))}, Data: data}
	n := testing.AllocsPerRun(200, func() { ss.handle0(pkt) })
	t.Logf("%v allocations per request (%s)", n, runtime.Version())
	if n > explicitAllocs() {
		t.Errorf("%v allocations per request with nothing configured, budget %v", n, explicitAllocs())
	}
	// Configured, the decision and the events cost what they describe.
	s.opts.authorizer = func(context.Context, Operation) error { return nil }
	s.opts.events = func(SecurityEvent) {}
	t.Logf("%v allocations per request with an Authorizer and events", testing.AllocsPerRun(200, func() { ss.handle0(pkt) }))
}

// TestCallbackExitsServer: every request handler that calls runtime.Goexit
// ends the handling of the packet in hand only: it is not answered, the
// failure is logged, and the connection's next request is answered.
func TestCallbackExitsServer(t *testing.T) {
	exiting := func(context.Context, *Request) cip.Response { runtime.Goexit(); return cip.Response{} }
	for _, tc := range []struct {
		name  string
		setup func(*Server)
		req   cip.Request
	}{
		{"ServiceFunc", func(s *Server) {
			o := NewObject(0x65, 1)
			o.AddInstance(1)
			o.HandleService(0x4B, exiting)
			s.RegisterObject(o)
		}, cip.Request{Service: 0x4B, Path: cip.ObjectPath(0x65, 1)}},
		{"Attribute.Get", func(s *Server) {
			o := NewObject(0x65, 1)
			o.AddInstance(1).SetAttribute(1, Attribute{Get: func() []byte { runtime.Goexit(); return nil }})
			s.RegisterObject(o)
		}, cip.Request{Service: cip.ServiceGetAttributeSingle, Path: cip.AttributePath(0x65, 1, 1)}},
		{"Attribute.Set", func(s *Server) {
			o := NewObject(0x65, 1)
			o.AddInstance(1).SetAttribute(1, Attribute{Set: func([]byte) cip.GeneralStatus { runtime.Goexit(); return 0 }})
			s.RegisterObject(o)
		}, cip.Request{Service: cip.ServiceSetAttributeSingle, Path: cip.AttributePath(0x65, 1, 1), Data: []byte{1}}},
		{"SymbolHandler", func(s *Server) { s.HandleSymbols(symbolFunc(exiting)) },
			cip.Request{Service: 0x4C, Path: cip.Path{cip.SymbolSegment{Name: "tag"}}}},
		{"Assembly.OnWrite", func(s *Server) { s.Assembly(asmOut).OnWrite(func([]byte, bool) { runtime.Goexit() }) },
			cip.Request{Service: cip.ServiceSetAttributeSingle, Path: cip.AttributePath(cip.ClassAssembly, asmOut, 3), Data: make([]byte, asmSize)}},
		{"MultipleService", func(s *Server) { s.HandleSymbols(symbolFunc(exiting)) },
			cip.Request{Service: cip.ServiceMultipleServicePacket, Path: cip.MessageRouterPath()}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log := &recLogger{}
			ev := &recEvents{}
			s := startIOServer(t, WithLogger(log), WithSecurityEvents(ev.add))
			tc.setup(s)
			p := dialPeer(t, s)
			p.register()
			req := tc.req
			if req.Service == cip.ServiceMultipleServicePacket {
				req = mspRequest(t, cip.Request{Service: cip.ServiceGetAttributeSingle, Path: cip.AttributePath(1, 1, 1)},
					cip.Request{Service: 0x4C, Path: cip.Path{cip.SymbolSegment{Name: "tag"}}})
			}
			p.sendRequest(req)
			p.expectSilence(300 * time.Millisecond)
			if r := p.get(cip.ClassIdentity, 1, 1); !r.OK() {
				t.Errorf("next request: %s", r.Status)
			}
			if n := len(ev.of(EventCallbackExited)); n != 1 {
				t.Errorf("%d exits reported", n)
			}
			if !log.waitLine("runtime.Goexit") {
				t.Error("exit not logged as runtime.Goexit")
			}
		})
	}
}

// TestCallbackExitsServerReset: a reset handler that ends its goroutine.
func TestCallbackExitsServerReset(t *testing.T) {
	s := startServer(t, WithResetHandler(func(uint8) cip.GeneralStatus { runtime.Goexit(); return 0 }))
	p := dialPeer(t, s)
	p.register()
	p.sendRequest(cip.Request{Service: cip.ServiceReset, Path: cip.ObjectPath(cip.ClassIdentity, 1)})
	p.expectSilence(300 * time.Millisecond)
	if r := p.get(cip.ClassIdentity, 1, 1); !r.OK() {
		t.Errorf("next request: %s", r.Status)
	}
}

// TestCallbackExitsClass3: a handler that ends its goroutine on a Class 3
// connection: no answer; the repeat of the request is handled again.
func TestCallbackExitsClass3(t *testing.T) {
	s := startServer(t)
	var n atomic.Int32
	o := NewObject(0x65, 1)
	o.AddInstance(1)
	o.HandleService(0x4B, func(context.Context, *Request) cip.Response {
		if n.Add(1) == 1 {
			runtime.Goexit()
		}
		return cip.Response{}
	})
	s.RegisterObject(o)
	p := dialPeer(t, s)
	p.register()
	reply, _ := p.mustOpen(class3())
	req := cip.Request{Service: 0x4B, Path: cip.ObjectPath(0x65, 1)}
	msg, _ := req.Encode()
	data, _ := encap.RRData{Items: []encap.Item{encap.ConnectedAddress(reply.OTConnID), {Type: encap.ItemConnectedData, Data: append([]byte{1, 0}, msg...)}}}.Encode()
	p.send(encap.CommandSendUnitData, p.handle, data)
	p.expectSilence(300 * time.Millisecond)
	if _, _, r := connectedResponse(t, p.unitData(reply.OTConnID, 1, req)); !r.OK() || n.Load() != 2 {
		t.Errorf("repeat: %s, %d calls", r.Status, n.Load())
	}
}

// TestCallbackExitsConfiguration: a configuration OnWrite that ends its
// goroutine: the Forward_Open is not answered and leaves no connection
// behind; the output can be owned again.
func TestCallbackExitsConfiguration(t *testing.T) {
	ev := &recEvents{}
	s := startIOServer(t, WithSecurityEvents(ev.add))
	var n atomic.Int32
	s.Assembly(asmCfg).OnWrite(func([]byte, bool) {
		if n.Add(1) == 1 {
			runtime.Goexit()
		}
	})
	p := dialPeer(t, s)
	p.register()
	fo := fwdOpen(1, cip.TriggerCyclic, ioPath(asmCfg, asmOut, asmIn))
	fo.Path = append(fo.Path, cip.DataSegment{Data: make([]byte, cfgSize)})
	p.sendRequest(foRequest(t, fo))
	p.expectSilence(300 * time.Millisecond)
	if len(s.Connections()) != 0 {
		t.Fatal("connection left behind")
	}
	if c := ev.of(EventCIPConnectionClosed); len(c) != 1 || !errors.Is(c[0].Err, ethernetip.ErrCallbackExited) {
		t.Errorf("closed %+v", c)
	}
	fo2 := fwdOpen(1, cip.TriggerCyclic, ioPath(asmCfg, asmOut, asmIn))
	fo2.Path = append(fo2.Path, cip.DataSegment{Data: make([]byte, cfgSize)})
	p.mustOpen(fo2, newIOSocket(t).sockaddrTO())
}

// TestCallbackExitsIO: an output's OnWrite for I/O data that ends its
// delivery goroutine: delivery goes on, and the next datagram is written.
func TestCallbackExitsIO(t *testing.T) {
	s := startIOServer(t)
	writes := make(chan struct{}, 16)
	var n atomic.Int32
	s.Assembly(asmOut).OnWrite(func([]byte, bool) {
		writes <- struct{}{}
		if n.Add(1) == 1 {
			runtime.Goexit()
		}
	})
	p := dialPeer(t, s)
	p.register()
	sock := newIOSocket(t)
	reply, _ := p.mustOpen(fwdOpen(1, cip.TriggerCyclic, ioPath(0, asmOut, asmIn)), sock.sockaddrTO())
	for seq := uint32(1); seq <= 2; seq++ {
		sock.sendIO(s, reply.OTConnID, seq, implicit.AppendPayload(nil, 1, implicit.FormatHeader32,
			implicit.Payload{SeqCount: uint16(seq), Header: implicit.RunBit, Data: make([]byte, asmSize)}))
		select {
		case <-writes:
		case <-time.After(5 * time.Second):
			t.Fatalf("datagram %d not written", seq)
		}
	}
	if st, ok := s.IOStats(reply.OTConnID); !ok || st.Received != 2 {
		t.Errorf("stats %+v", st)
	}
}

// exitingMetrics implements the server's metrics: the hook named exit
// ends its goroutine the first time it is called.
type exitingMetrics struct {
	exit string
	done atomic.Bool
}

func (m *exitingMetrics) hook(name string) {
	if name == m.exit && m.done.CompareAndSwap(false, true) {
		runtime.Goexit()
	}
}
func (m *exitingMetrics) OnConnect(net.Addr)                        { m.hook("OnConnect") }
func (m *exitingMetrics) OnDisconnect(net.Addr, error)              { m.hook("OnDisconnect") }
func (m *exitingMetrics) OnPacketSent(net.Addr, encap.Command, int) { m.hook("OnPacketSent") }
func (m *exitingMetrics) OnPacketReceived(net.Addr, encap.Command, int) {
	m.hook("OnPacketReceived")
}
func (m *exitingMetrics) OnDecodeError(net.Addr, error) { m.hook("OnDecodeError") }
func (m *exitingMetrics) OnHandled(net.Addr, cip.Service, cip.GeneralStatus, time.Duration) {
	m.hook("OnHandled")
}
func (m *exitingMetrics) OnConnectionOpened(net.Addr, ethernetip.ConnectionInfo) {
	m.hook("OnConnectionOpened")
}
func (m *exitingMetrics) OnConnectionClosed(net.Addr, ethernetip.ConnectionInfo, error) {
	m.hook("OnConnectionClosed")
}
func (m *exitingMetrics) OnIOSent(uint32, int)         { m.hook("OnIOSent") }
func (m *exitingMetrics) OnIOReceived(uint32, int)     { m.hook("OnIOReceived") }
func (m *exitingMetrics) OnIODropped(net.Addr, string) { m.hook("OnIODropped") }

// TestMetricsExit: each metrics hook that ends its goroutine once leaves
// the server serving: a new connection registers, opens an I/O connection
// whose data flows, and the server closes.
func TestMetricsExit(t *testing.T) {
	for _, hook := range []string{"OnConnect", "OnDisconnect", "OnPacketSent", "OnPacketReceived", "OnDecodeError",
		"OnHandled", "OnConnectionOpened", "OnConnectionClosed", "OnIOSent", "OnIOReceived", "OnIODropped"} {
		t.Run(hook, func(t *testing.T) {
			m := &exitingMetrics{exit: hook}
			s := startIOServer(t, WithMetrics(m))
			writes := make(chan struct{}, 64)
			s.Assembly(asmOut).OnWrite(func([]byte, bool) {
				select {
				case writes <- struct{}{}:
				default:
				}
			})
			// A first exchange that calls every hook once, tolerating the
			// packet in hand lost.
			p := dialPeer(t, s)
			p.send(encap.CommandRegisterSession, 0, encap.Register{ProtocolVersion: 1}.Encode())
			if r, err := p.tryRecv(300 * time.Millisecond); err == nil {
				p.handle = r.Session
			}
			sock := newIOSocket(t)
			if p.handle != 0 {
				p.sendRequest(cip.Request{Service: 0x01})
				_, _ = p.tryRecv(300 * time.Millisecond)
				p.send(encap.CommandSendRRData, p.handle, []byte{1, 2, 3})
				_, _ = p.tryRecv(300 * time.Millisecond)
				p.sendRequest(foRequest(t, inputOnly()))
				_, _ = p.tryRecv(300 * time.Millisecond)
			}
			sock.sendIO(s, 0x7FFF_FFFF, 1, []byte{0, 0})
			_ = p.c.Close()
			// The server serves on.
			waitFor(t, "first connection gone", func() bool { return s.tcpConns() == 0 })
			// Closed on a goroutine of its own: OnConnectionClosed runs on
			// it.
			for _, c := range s.Connections() {
				go s.CloseConnection(c.OTConnID)
			}
			waitFor(t, "first I/O connection gone", func() bool { return len(s.Connections()) == 0 })
			q := dialPeer(t, s)
			q.register()
			reply, _ := q.mustOpen(fwdOpen(1, cip.TriggerCyclic, ioPath(0, asmOut, asmIn)), sock.sockaddrTO())
			for seq := uint32(1); seq <= 3; seq++ {
				sock.sendIO(s, reply.OTConnID, seq, implicit.AppendPayload(nil, 1, implicit.FormatHeader32,
					implicit.Payload{SeqCount: uint16(seq), Header: implicit.RunBit, Data: make([]byte, asmSize)}))
			}
			select {
			case <-writes:
			case <-time.After(5 * time.Second):
				t.Fatal("I/O data not written")
			}
			if r := q.get(cip.ClassIdentity, 1, 1); !r.OK() {
				t.Errorf("request: %s", r.Status)
			}
			_ = q.c.Close()
			waitFor(t, "the hook called", m.done.Load)
		})
	}
}

// TestAuthorizerConnectedConnectionServices: a Forward_Open and a
// Forward_Close sent on a Class 3 connection, or carried by an
// Unconnected_Send, are decided with what carried them.
func TestAuthorizerConnectedConnectionServices(t *testing.T) {
	a := &recAuth{}
	a.set(func(Operation) error { return nil })
	ev := &recEvents{}
	s := startIOServer(t, WithAuthorizer(a.authorize), WithSecurityEvents(ev.add))
	p := dialPeer(t, s)
	p.register()
	c3, _ := p.mustOpen(class3())
	last := func(k OperationKind) Operation {
		ops := a.all()
		for i := len(ops) - 1; i >= 0; i-- {
			if ops[i].Kind == k {
				return ops[i]
			}
		}
		t.Fatalf("no %v decision", k)
		return Operation{}
	}
	fo := class3()
	if _, _, r := connectedResponse(t, p.unitData(c3.OTConnID, 1, foRequest(t, fo))); !r.OK() {
		t.Fatalf("connected Forward_Open: %s", r.Status)
	}
	if op := last(OpForwardOpen); op.Command != encap.CommandSendUnitData || op.ConnID != c3.OTConnID || !op.Connected {
		t.Errorf("connected Forward_Open decision %+v", op)
	}
	if _, _, r := connectedResponse(t, p.unitData(c3.OTConnID, 2, fcRequest(t, fo.Triad, fo.Path))); !r.OK() {
		t.Fatalf("connected Forward_Close: %s", r.Status)
	}
	if op := last(OpForwardClose); op.Command != encap.CommandSendUnitData || op.ConnID != c3.OTConnID {
		t.Errorf("connected Forward_Close decision %+v", op)
	}
	fo = class3()
	p.mustOpen(fo)
	if r := p.do(usRequest(t, fcRequest(t, fo.Triad, fo.Path))); !r.OK() {
		t.Fatalf("routed Forward_Close: %s", r.Status)
	}
	if op := last(OpForwardClose); !slices.Equal(op.Via, []cip.Service{cip.ServiceUnconnectedSend}) || op.Command != encap.CommandSendRRData {
		t.Errorf("routed Forward_Close decision %+v", op)
	}
	// A connected request that does not decode: the event names the
	// connection's command.
	data, _ := encap.RRData{Items: []encap.Item{encap.ConnectedAddress(c3.OTConnID), {Type: encap.ItemConnectedData, Data: []byte{3, 0, 0x0E}}}}.Encode()
	p.send(encap.CommandSendUnitData, p.handle, data)
	p.recv()
	m := ev.of(EventMalformed)
	if len(m) == 0 || m[len(m)-1].Command != encap.CommandSendUnitData {
		t.Errorf("malformed connected request %+v", m)
	}
}

// TestAuthorizerConnectionRefusedMetrics: a refused TCP connection is
// reported to Metrics.OnDisconnect with the refusal.
func TestAuthorizerConnectionRefusedMetrics(t *testing.T) {
	m := newRecMetrics()
	s := startServer(t, WithAuthorizer(func(context.Context, Operation) error { return errRefuseAll }), WithMetrics(m))
	p := dialPeer(t, s)
	p.expectClosed()
	waitFor(t, "OnDisconnect", func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		return len(m.discs) == 1 && errors.Is(m.discs[0], errRefuseAll)
	})
}

// TestAuthorizerSessionTableFilled: a RegisterSession allowed after
// another session took the last place is refused as one beyond the table.
func TestAuthorizerSessionTableFilled(t *testing.T) {
	asked := make(chan struct{})
	release := make(chan struct{})
	var first atomic.Bool
	s := startServer(t, WithMaxSessions(1), WithAuthorizer(func(_ context.Context, op Operation) error {
		if op.Kind == OpRegisterSession && first.CompareAndSwap(false, true) {
			close(asked)
			<-release
		}
		return nil
	}))
	p1 := dialPeer(t, s)
	p1.send(encap.CommandRegisterSession, 0, encap.Register{ProtocolVersion: 1}.Encode())
	<-asked
	p2 := dialPeer(t, s)
	p2.register()
	close(release)
	if r := p1.recv(); r.Status != encap.StatusInsufficientMemory || s.Sessions() != 1 {
		t.Errorf("RegisterSession after the table filled: %s, %d sessions", r.Status, s.Sessions())
	}
}

// TestCallbackExitsAfterDisconnect: a handler that ends its goroutine
// after its connection was disconnected: nothing takes over, and the
// connection's end is reported.
func TestCallbackExitsAfterDisconnect(t *testing.T) {
	ev := &recEvents{}
	s := startServer(t, WithSecurityEvents(ev.add))
	entered := make(chan Peer, 1)
	o := NewObject(0x65, 1)
	o.AddInstance(1)
	o.HandleService(0x4B, func(ctx context.Context, r *Request) cip.Response {
		entered <- r.Peer
		<-ctx.Done()
		runtime.Goexit()
		return cip.Response{}
	})
	s.RegisterObject(o)
	p := dialPeer(t, s)
	p.register()
	p.sendRequest(cip.Request{Service: 0x4B, Path: cip.ObjectPath(0x65, 1)})
	peer := <-entered
	s.Disconnect(peer.Conn)
	p.expectClosed()
	waitFor(t, "the end reported", func() bool {
		c := ev.of(EventConnectionClosed)
		// Ended by the application (Disconnect): no error.
		return len(c) == 1 && c[0].Err == nil && len(ev.of(EventCallbackExited)) == 1
	})
	waitFor(t, "no session left", func() bool { return s.Sessions() == 0 && s.tcpConns() == 0 })
}

// TestConnectionClosedHookExits: OnConnectionClosed that ends the session
// goroutine while its Class 3 connections close: all of them close.
func TestConnectionClosedHookExits(t *testing.T) {
	m := &exitingMetrics{exit: "OnConnectionClosed"}
	s := startServer(t, WithMetrics(m))
	p := dialPeer(t, s)
	p.register()
	p.mustOpen(class3())
	p.mustOpen(class3())
	_ = p.c.Close()
	waitFor(t, "both connections closed", func() bool { return len(s.Connections()) == 0 && s.Sessions() == 0 })
	// OnConnectionClosed is called on the server's report lane, after the
	// connection left Connections: it is waited for, not checked at once.
	waitFor(t, "OnConnectionClosed called", m.done.Load)
}

// TestIOStatsWhileOpening: a connection whose configuration is being
// written is listed, without counters yet.
func TestIOStatsWhileOpening(t *testing.T) {
	s := startIOServer(t)
	got := make(chan bool, 1)
	s.Assembly(asmCfg).OnWrite(func([]byte, bool) {
		for _, c := range s.Connections() {
			st, ok := s.IOStats(c.OTConnID)
			got <- ok && st.Received == 0
		}
	})
	p := dialPeer(t, s)
	p.register()
	fo := fwdOpen(1, cip.TriggerCyclic, append(ioPath(asmCfg, asmOut, asmIn), cip.DataSegment{Data: make([]byte, cfgSize)}))
	p.mustOpen(fo, newIOSocket(t).sockaddrTO())
	select {
	case ok := <-got:
		if !ok {
			t.Error("IOStats of an opening connection")
		}
	default:
		t.Fatal("the opening connection not listed")
	}
}

// TestCopyPath: the copy of a path shares no octets with it.
func TestCopyPath(t *testing.T) {
	if copyPath(nil) != nil {
		t.Error("copy of nil")
	}
	p := cip.Path{cip.PortSegment{Port: 1, Link: []byte{7}}, cip.NetworkSegment{Subtype: 1, Data: []byte{8}}, cip.DataSegment{Data: []byte{9}}, cip.ClassSegment(1)}
	c := copyPath(p)
	c[0].(cip.PortSegment).Link[0] = 0
	c[1].(cip.NetworkSegment).Data[0] = 0
	c[2].(cip.DataSegment).Data[0] = 0
	if p[0].(cip.PortSegment).Link[0] != 7 || p[1].(cip.NetworkSegment).Data[0] != 8 || p[2].(cip.DataSegment).Data[0] != 9 || c[3] != p[3] {
		t.Errorf("copy %v of %v", c, p)
	}
}
