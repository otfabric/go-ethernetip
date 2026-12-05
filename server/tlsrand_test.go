// SPDX-License-Identifier: MIT

package server

import (
	crand "crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/encap"
	"github.com/otfabric/go-ethernetip/internal/testenv"
)

// blockingRand is a tls.Config.Rand of the application's: once armed, it
// blocks its first call until release is closed, and records the stack of
// that call.
type blockingRand struct {
	armed   atomic.Bool
	once    sync.Once
	entered chan string
	release chan struct{}
}

func (r *blockingRand) Read(p []byte) (int, error) {
	if r.armed.Load() {
		blocked := false
		r.once.Do(func() {
			buf := make([]byte, 8192)
			r.entered <- string(buf[:runtime.Stack(buf, false)])
			blocked = true
		})
		if blocked {
			<-r.release
		}
	}
	return crand.Read(p)
}

// TestTLSApplicationRandNotUsedAfterHandshake (C11, lifecycle: Shutdown
// runs no application code on its caller and is bounded): with a TLS 1.2
// CBC suite, which the peer may choose among the server's defaults,
// crypto/tls reads tls.Config.Rand for every record it writes after the
// handshake: the reply, on the session goroutine, and the close_notify of
// Shutdown, on its caller. WithTLS refuses a configuration with a Rand, so
// that no application code runs there; were it accepted, Close would have
// to stay bounded while that Rand blocks.
func TestTLSApplicationRandNotUsedAfterHandshake(t *testing.T) {
	for _, tc := range []struct {
		name  string
		where string
		arm   func(p *peer, r *blockingRand)
	}{
		{"reply on the session goroutine", "(*session).write", func(p *peer, r *blockingRand) {
			r.armed.Store(true)
			p.send(encap.CommandRegisterSession, 0, encap.Register{ProtocolVersion: 1}.Encode())
		}},
		{"close_notify on Shutdown's caller", "(*Server).Shutdown", func(p *peer, r *blockingRand) {
			p.register()
			r.armed.Store(true)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const bound = 100 * time.Millisecond
			cert := selfSigned(t)
			r := &blockingRand{entered: make(chan string, 1), release: make(chan struct{})}
			t.Cleanup(func() { close(r.release) })
			cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, Rand: r}
			if _, err := New(WithTLS(cfg)); errors.Is(err, ethernetip.ErrInvalidOption) {
				return // the application's Rand cannot run after the handshake
			}
			s, _ := serving(t, WithCloseTimeout(bound), WithTLS(cfg))
			pool := x509.NewCertPool()
			leaf, _ := x509.ParseCertificate(cert.Certificate[0])
			pool.AddCert(leaf)
			c, err := tls.Dial("tcp4", s.Addr().String(), &tls.Config{RootCAs: pool, ServerName: "127.0.0.1",
				MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA}})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = c.Close() })
			p := &peer{t: t, c: c}
			tc.arm(p, r)
			var stack string
			closed := make(chan struct{})
			if tc.where == "(*session).write" {
				select {
				case stack = <-r.entered:
				case <-time.After(testenv.LeakWait):
					t.Fatal("Rand was not called for the reply")
				}
				go func() { defer close(closed); _ = s.Close() }()
			} else {
				go func() { defer close(closed); _ = s.Close() }()
				select {
				case stack = <-r.entered:
				case <-closed:
				}
			}
			if !returnsWithin(testenv.LeakWait, func() { <-closed }) {
				t.Fatalf("Close has not returned after %v (WithCloseTimeout %v) while tls.Config.Rand blocks in %s; Abandoned=%d; Rand's stack contains %q: %v",
					testenv.LeakWait, bound, tc.name, s.Abandoned(), tc.where, strings.Contains(stack, tc.where))
			}
		})
	}
}

// TestTLSConfigForClientWithRandFailsHandshake: a configuration that the
// application's GetConfigForClient returns with a Rand fails the
// handshake, reported as EventHandshakeFailed; the server goes on and
// Close is bounded. A configuration without one is used.
func TestTLSConfigForClientWithRandFailsHandshake(t *testing.T) {
	cert := selfSigned(t)
	var withRand atomic.Bool
	withRand.Store(true)
	inner := &tls.Config{Certificates: []tls.Certificate{cert}, Rand: crand.Reader}
	plain := &tls.Config{Certificates: []tls.Certificate{cert}}
	failed := make(chan error, 4)
	s, _ := serving(t, WithCloseTimeout(100*time.Millisecond),
		WithSecurityEvents(func(e SecurityEvent) {
			if e.Kind == EventHandshakeFailed {
				failed <- e.Err
			}
		}),
		WithTLS(&tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			if withRand.Load() {
				return inner, nil
			}
			return plain, nil
		}}))
	pool := x509.NewCertPool()
	leaf, _ := x509.ParseCertificate(cert.Certificate[0])
	pool.AddCert(leaf)
	ccfg := &tls.Config{RootCAs: pool, ServerName: "127.0.0.1"}
	if c, err := tls.Dial("tcp4", s.Addr().String(), ccfg); err == nil {
		_ = c.Close()
		t.Fatal("the handshake with a configuration that has a Rand succeeded")
	}
	select {
	case err := <-failed:
		if !errors.Is(err, errTLSRand) {
			t.Errorf("EventHandshakeFailed with %v, want errTLSRand", err)
		}
	case <-time.After(testenv.LeakWait):
		t.Fatal("no EventHandshakeFailed")
	}
	withRand.Store(false)
	c, err := tls.Dial("tcp4", s.Addr().String(), ccfg)
	if err != nil {
		t.Fatalf("the handshake with a configuration without a Rand: %v", err)
	}
	p := &peer{t: t, c: c}
	p.register()
	_ = c.Close()
	if !returnsWithin(testenv.LeakWait, func() { _ = s.Close() }) {
		t.Fatal("Close has not returned")
	}
}

// TestWithTLSRefusesRand: WithTLS refuses a configuration with a Rand.
func TestWithTLSRefusesRand(t *testing.T) {
	_, err := New(WithTLS(&tls.Config{Rand: crand.Reader}))
	if !errors.Is(err, ethernetip.ErrInvalidOption) {
		t.Fatalf("New = %v, want ErrInvalidOption", err)
	}
}
