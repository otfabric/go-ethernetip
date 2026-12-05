// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"net"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/encap"
)

// blockingRand is a tls.Config.Rand that, once armed, records the stack of
// its caller and waits for the gate.
type blockingRand struct {
	armed   atomic.Bool
	g       *releaseGate
	entered chan string
}

func (r *blockingRand) Read(b []byte) (int, error) {
	if r.armed.Load() {
		select {
		case r.entered <- string(debug.Stack()):
		default:
		}
		<-r.g.ch
	}
	return rand.Read(b)
}

// TestTLSApplicationRandNotUsedAfterHandshake (C11, CONC-R02; WithTLS:
// after the handshake no application code runs on the session's reader or
// on Close's caller). With TLS 1.2 and a CBC suite, crypto/tls reads
// tls.Config.Rand for every record it writes:
//   - "alert on the reader": the target sends one record that does not
//     authenticate; the reader's crypto/tls answers it with an alert, whose
//     encryption reads Rand on the session's reader, holding the TLS
//     connection's output lock;
//   - "UnRegisterSession on Close's caller": Close encrypts its
//     UnRegisterSession, reading Rand on its own caller.
//
// WithTLS refuses a configuration with a Rand (ErrInvalidOption); if it
// were accepted, Close must still stay bounded while that Rand blocks.
func TestTLSApplicationRandNotUsedAfterHandshake(t *testing.T) {
	for _, inject := range []bool{true, false} {
		name := "UnRegisterSession on Close's caller"
		if inject {
			name = "alert on the reader"
		}
		t.Run(name, func(t *testing.T) { tlsRandAfterHandshake(t, inject, false) })
	}
}

// TestTLSConfigChangedAfterOptionNotUsed: WithTLS uses a copy of the
// configuration, so a Rand set on it after New never reaches crypto/tls:
// the scenarios of TestTLSApplicationRandNotUsedAfterHandshake with the
// Rand set late call no application Rand, and Close stays bounded.
func TestTLSConfigChangedAfterOptionNotUsed(t *testing.T) {
	for _, inject := range []bool{true, false} {
		name := "UnRegisterSession on Close's caller"
		if inject {
			name = "alert on the reader"
		}
		t.Run(name, func(t *testing.T) { tlsRandAfterHandshake(t, inject, true) })
	}
}

// tlsRandAfterHandshake runs the scenario; late sets the Rand on the
// configuration after New instead of before WithTLS.
func tlsRandAfterHandshake(t *testing.T, bad, late bool) {
	scfg, pool := selfSigned(t)
	scfg = scfg.Clone()
	scfg.MaxVersion = tls.VersionTLS12
	scfg.CipherSuites = []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	r := &blockingRand{g: newReleaseGate(t), entered: make(chan string, 1)}
	cfg := &tls.Config{RootCAs: pool}
	if !late {
		cfg.Rand = r
	}
	c, err := New(ln.Addr().String(), WithCloseTimeout(100e6), WithTLS(cfg))
	if late {
		cfg.Rand = r // a change after the option
	} else if errors.Is(err, ethernetip.ErrInvalidOption) {
		// Refused: crypto/tls uses crypto/rand, never the application's.
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	inject := make(chan struct{})
	served := make(chan struct{})
	t.Cleanup(func() { _ = ln.Close(); <-served })
	go func() {
		defer close(served)
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = raw.Close() }()
		tc := tls.Server(raw, scfg)
		if tc.Handshake() != nil {
			return
		}
		pkt, _, err := encap.ReadPacket(tc, nil, 0)
		if err != nil {
			return
		}
		h := pkt.Header
		h.Session = 0x11223344
		b, _ := encap.Packet{Header: h, Data: pkt.Data}.Encode()
		_, _ = tc.Write(b)
		<-inject
		if bad {
			// One application-data record that does not authenticate.
			_, _ = raw.Write(append([]byte{23, 3, 3, 0, 64}, make([]byte, 64)...))
		}
		buf := make([]byte, 512)
		for {
			if _, err := raw.Read(buf); err != nil {
				return
			}
		}
	}()
	if err := c.Connect(ctxT(t)); err != nil {
		t.Fatal(err)
	}
	if st := c.TLS(); st == nil || st.Version != tls.VersionTLS12 || st.CipherSuite != tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA {
		t.Fatalf("TLS state %+v, want TLS 1.2 with ECDHE_ECDSA_AES_128_CBC_SHA", st)
	}
	r.armed.Store(true)
	close(inject)
	where := "Close's caller"
	if bad {
		var stack string
		wait := ctxT(t)
		if late {
			// No Rand is expected; give the reader the time to answer the
			// bad record.
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			wait = ctx
		}
		select {
		case stack = <-r.entered:
		case <-wait.Done():
			if !late {
				t.Fatal("tls.Config.Rand was not called after the bad record")
			}
		}
		if late && stack != "" {
			t.Error("the Rand set on the configuration after New was called")
		}
		where = "another goroutine"
		if strings.Contains(stack, "readLoop") {
			where = "the session's reader"
		}
	}
	if !boundedBy(t, budgetWait, func() { _ = c.Close() }, r.g) {
		t.Errorf("Close has not returned after %v (WithCloseTimeout 100ms) while tls.Config.Rand blocks on %s", budgetWait, where)
	}
	if late {
		select {
		case <-r.entered:
			t.Error("the Rand set on the configuration after New was called")
		default:
		}
	}
}
