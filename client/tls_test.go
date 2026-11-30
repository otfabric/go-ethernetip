// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/server"
)

// events collects a client's security events.
type events struct {
	mu  sync.Mutex
	evs []SecurityEvent
}

func (e *events) add(ev SecurityEvent) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.evs = append(e.evs, ev)
}

func (e *events) all() []SecurityEvent {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]SecurityEvent(nil), e.evs...)
}

// TestTLSState: the target's TLS state, verified, while connected only; a
// copy; and nil without TLS.
func TestTLSState(t *testing.T) {
	cfg, pool := selfSigned(t)
	_, addr := startServer(t, server.WithTLS(cfg))
	c, err := New(addr, WithTLS(&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}))
	if err != nil {
		t.Fatal(err)
	}
	if c.TLS() != nil {
		t.Error("TLS state before Connect")
	}
	if err := c.Connect(ctxT(t)); err != nil {
		t.Fatal(err)
	}
	st := c.TLS()
	if st == nil || !st.HandshakeComplete || len(st.VerifiedChains) == 0 || len(st.PeerCertificates) == 0 {
		t.Fatalf("TLS state %+v", st)
	}
	st.VerifiedChains = nil
	if len(c.TLS().VerifiedChains) == 0 {
		t.Error("the state is not a copy")
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if c.TLS() != nil {
		t.Error("TLS state after Close")
	}

	// InsecureSkipVerify: the certificate is there, claimed, not verified.
	ic := dialT(t, addr, WithTLS(&tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})) //nolint:gosec // the test of a claimed certificate
	if st := ic.TLS(); st == nil || len(st.PeerCertificates) == 0 || len(st.VerifiedChains) != 0 {
		t.Fatalf("claimed TLS state %+v", st)
	}

	_, plain := startServer(t)
	if pc := dialT(t, plain); pc.TLS() != nil {
		t.Error("TLS state without TLS")
	}
}

// TestHandshakeFailedEvent: a handshake that fails is a typed fact, with
// the error the caller gets wrapped in ErrConnectFailed, and nothing else
// is sent.
func TestHandshakeFailedEvent(t *testing.T) {
	cfg, pool := selfSigned(t)
	_, addr := startServer(t, server.WithTLS(cfg))
	_, plain := startServer(t)

	// A target whose certificate the client does not trust.
	var ev events
	_, err := Dial(ctxT(t), addr, WithTLS(&tls.Config{MinVersion: tls.VersionTLS12}), WithSecurityEvents(ev.add))
	evs := ev.all()
	if !errors.Is(err, ethernetip.ErrConnectFailed) || len(evs) != 1 {
		t.Fatalf("untrusted: %v, events %+v", err, evs)
	}
	got := evs[0]
	var cve *tls.CertificateVerificationError
	if got.Kind != EventHandshakeFailed || got.Target != addr || got.Session != 0 || got.ConnID != 0 ||
		!errors.As(got.Err, &cve) || !errors.Is(err, got.Err) {
		t.Fatalf("event %+v (caller %v)", got, err)
	}

	// A target that speaks plain EtherNet/IP: no TLS record comes back.
	var pev events
	_, err = Dial(ctxT(t), plain, WithTLS(&tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}), //nolint:gosec // the peer is not TLS at all
		WithTimeout(2*time.Second), WithSecurityEvents(pev.add))
	if evs := pev.all(); !errors.Is(err, ethernetip.ErrConnectFailed) || len(evs) != 1 || evs[0].Kind != EventHandshakeFailed || evs[0].Err == nil {
		t.Fatalf("plain target: %v, events %+v", err, evs)
	}

	// A target that accepts and never answers: the handshake times out.
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		var held []net.Conn
		defer func() {
			for _, c := range held {
				_ = c.Close()
			}
		}()
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			held = append(held, c)
		}
	}()
	var sev events
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_, err = Dial(ctx, l.Addr().String(), WithTLS(&tls.Config{MinVersion: tls.VersionTLS12}), WithSecurityEvents(sev.add))
	if evs := sev.all(); !errors.Is(err, ethernetip.ErrConnectFailed) || len(evs) != 1 || !errors.Is(evs[0].Err, context.DeadlineExceeded) {
		t.Fatalf("silent target: %v, events %+v", err, evs)
	}

	// Without WithSecurityEvents the failure costs nothing more.
	if _, err := Dial(ctxT(t), addr, WithTLS(&tls.Config{MinVersion: tls.VersionTLS12})); !errors.Is(err, ethernetip.ErrConnectFailed) {
		t.Fatal(err)
	}
	// A handshake that succeeds reports nothing.
	var ok events
	dialT(t, addr, WithTLS(&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}), WithSecurityEvents(ok.add))
	if evs := ok.all(); len(evs) != 0 {
		t.Fatalf("events of a good handshake %+v", evs)
	}
}
