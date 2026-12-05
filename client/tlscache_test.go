// SPDX-License-Identifier: MIT

package client

import (
	"crypto/tls"
	"errors"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/server"
)

// TestTLSRenegotiationRefused: a TLS configuration that accepts
// renegotiation is refused: a HelloRequest would run the handshake, with
// the application's callbacks, on the session's reader.
func TestTLSRenegotiationRefused(t *testing.T) {
	for _, r := range []tls.RenegotiationSupport{tls.RenegotiateOnceAsClient, tls.RenegotiateFreelyAsClient} {
		if _, err := New("127.0.0.1", WithTLS(&tls.Config{Renegotiation: r, MinVersion: tls.VersionTLS12})); !errors.Is(err, ethernetip.ErrInvalidOption) {
			t.Errorf("WithTLS with Renegotiation %d: %v, want ErrInvalidOption", r, err)
		}
	}
}

// holdCache is a ClientSessionCache whose Put blocks on a gate and counts
// its calls.
type holdCache struct {
	g    *holdGate
	puts atomic.Int32
	gets atomic.Int32
}

func (c *holdCache) Get(string) (*tls.ClientSessionState, bool) {
	c.gets.Add(1)
	return nil, false
}

func (c *holdCache) Put(string, *tls.ClientSessionState) {
	c.puts.Add(1)
	c.g.block()
}

// TestSessionCachePutOffConnect: the ClientSessionCache's Put, which a
// TLS 1.3 session ticket calls after the handshake, runs on a goroutine of
// the client's: a Put that blocks holds neither Connect nor the session's
// requests, and Close waits for it within its bound and counts it.
func TestSessionCachePutOffConnect(t *testing.T) {
	cfg, pool := selfSigned(t)
	_, addr := startServer(t, server.WithTLS(cfg))
	cache := &holdCache{g: newHoldGate(t)}
	var clock atomic.Int32
	c, err := New(addr, WithCloseTimeout(100*time.Millisecond), WithTLS(&tls.Config{
		RootCAs: pool, MinVersion: tls.VersionTLS13, ClientSessionCache: cache,
		Time: func() time.Time { clock.Add(1); return time.Now() },
	}))
	if err != nil {
		t.Fatal(err)
	}
	if !returnsBy(t, func() { err = c.Connect(ctxT(t)) }) {
		cache.g.open()
		t.Fatalf("Connect has not returned after %v while the ClientSessionCache's Put blocks", returnBound)
	}
	if err != nil {
		t.Fatal(err)
	}
	cache.g.waitEntered(t, "ClientSessionCache.Put")
	if _, err := c.Identity(ctxT(t)); err != nil {
		t.Fatalf("request while Put blocks: %v", err)
	}
	if cache.gets.Load() == 0 || clock.Load() == 0 {
		t.Errorf("Get called %d times, Time %d times during the handshake", cache.gets.Load(), clock.Load())
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if n := c.Abandoned(); n != 1 {
		t.Errorf("Abandoned = %d, want 1: the Put", n)
	}
	cache.g.open()
	eventually(t, 5*time.Second, "Put returned", func() bool { return c.AbandonedRunning() == 0 })
}

// recCache records the keys of its Put calls.
type recCache struct {
	mu   sync.Mutex
	keys []string
}

func (c *recCache) Get(string) (*tls.ClientSessionState, bool) { return nil, false }
func (c *recCache) Put(key string, _ *tls.ClientSessionState) {
	if key == "exit" {
		runtime.Goexit()
	}
	c.mu.Lock()
	c.keys = append(c.keys, key)
	c.mu.Unlock()
}

func (c *recCache) get() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.keys...)
}

// TestSessionPutsBounded: at most 16 Put calls wait, in order; those
// beyond, and those after Close, are dropped and counted. A Put that ends
// its goroutine (runtime.Goexit) leaves the next ones to a new goroutine.
func TestSessionPutsBounded(t *testing.T) {
	c, err := New("127.0.0.1", WithCloseTimeout(100*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	rec := &recCache{}
	sc := &sessionCache{app: rec, puts: c.puts}
	if s, ok := sc.Get("k"); s != nil || ok {
		t.Fatal("Get of an empty cache")
	}
	g0 := newHoldGate(t)
	c.puts.push(g0.block)
	g0.waitEntered(t, "the first Put")
	sc.Put("exit", nil)
	sc.Put("a", nil)
	g0.open()
	eventually(t, 5*time.Second, "the Put after the Goexit", func() bool { return len(rec.get()) == 1 })

	g := newHoldGate(t)
	c.puts.push(g.block)
	g.waitEntered(t, "the blocking Put")
	for range maxSessionPuts + 1 {
		sc.Put("b", nil)
	}
	if n := c.Drops().TLSSessionsDropped; n != 1 {
		t.Fatalf("TLSSessionsDropped = %d with %d waiting, want 1", n, maxSessionPuts)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	sc.Put("c", nil)
	if n := c.Drops().TLSSessionsDropped; n != maxSessionPuts+2 {
		t.Fatalf("TLSSessionsDropped = %d after Close, want %d", n, maxSessionPuts+2)
	}
	if n := c.Abandoned(); n != 1 {
		t.Fatalf("Abandoned = %d, want 1: the blocking Put", n)
	}
	g.open()
	eventually(t, 5*time.Second, "the blocking Put returned", func() bool { return c.AbandonedRunning() == 0 })
	if got := rec.get(); len(got) != 1 || got[0] != "a" {
		t.Fatalf("Put calls %v, want [a]", got)
	}
}

// TestTLSClockFrozen: the clock of a TLS connection calls the
// application's Time until the end of the handshake, then never again.
func TestTLSClockFrozen(t *testing.T) {
	var calls atomic.Int32
	base := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	k := &tlsClock{app: func() time.Time { calls.Add(1); return base }}
	if !k.now().Equal(base) || calls.Load() != 1 {
		t.Fatalf("before freeze: %d calls", calls.Load())
	}
	k.freeze()
	n := calls.Load()
	if got := k.now(); got.Before(base) || got.After(base.Add(time.Minute)) {
		t.Fatalf("after freeze: %v, want about %v", got, base)
	}
	if calls.Load() != n {
		t.Fatal("the application's Time called after freeze")
	}
	var none *tlsClock
	none.freeze()
}
