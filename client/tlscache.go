// SPDX-License-Identifier: MIT

package client

import (
	"crypto/tls"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otfabric/go-ethernetip/internal/workers"
)

// maxSessionPuts bounds the TLS sessions that wait for the
// ClientSessionCache's Put; those beyond are dropped and counted.
const maxSessionPuts = 16

// tlsConfig returns the configuration of one TLS connection: a copy of the
// one of WithTLS. Its ServerName is the host dialed when empty and the
// certificate is verified, as tls.Dial does; renegotiation is never
// accepted (a HelloRequest would run the handshake, with the
// application's callbacks, on the session's reader). With a
// ClientSessionCache, Put is handed to a goroutine of the client's
// (sessionCache), and Config.Time, which a session ticket after the
// handshake calls, is the clock tlsClock freezes at the end of the
// handshake: no application code runs on the session's reader.
func (c *Client) tlsConfig() (*tls.Config, *tlsClock) {
	cfg := c.opts.tls.Clone()
	if cfg.ServerName == "" && !cfg.InsecureSkipVerify {
		cfg.ServerName, _, _ = net.SplitHostPort(c.addr)
	}
	cfg.Renegotiation = tls.RenegotiateNever
	cfg.Rand = nil // crypto/rand (WithTLS)
	var clock *tlsClock
	if cfg.ClientSessionCache != nil {
		cfg.ClientSessionCache = &sessionCache{app: cfg.ClientSessionCache, puts: c.puts}
		if cfg.Time != nil {
			clock = &tlsClock{app: cfg.Time}
			cfg.Time = clock.now
		}
	}
	return cfg, clock
}

// sessionCache is the ClientSessionCache of the client's TLS connections
// in place of the application's: Get calls the application's, during the
// handshake on the goroutine that dials, which Connect bounds; Put hands
// the call to a goroutine of the client's (sessionPuts), as a session
// ticket after the handshake calls it on the session's reader.
type sessionCache struct {
	app  tls.ClientSessionCache
	puts *sessionPuts
}

func (sc *sessionCache) Get(key string) (*tls.ClientSessionState, bool) {
	return sc.app.Get(key)
}

func (sc *sessionCache) Put(key string, cs *tls.ClientSessionState) {
	sc.puts.push(func() { sc.app.Put(key, cs) })
}

// sessionPuts calls the ClientSessionCache's Put on a goroutine of the
// client's, a worker of c.wg, inside Worker.App, in the order of the
// calls; at most maxSessionPuts wait, and a call that finds the queue full
// or the client closed is dropped and counted (DropStats.TLSSessionsDropped).
// Shutdown closes it and waits for a Put in progress within its bound.
type sessionPuts struct {
	c    *Client
	wake chan struct{}

	mu      sync.Mutex
	queue   []func()
	closed  bool
	running bool // the goroutine exists
	dropped uint64
}

// push queues the call f, or drops and counts it. It never blocks.
func (p *sessionPuts) push(f func()) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || len(p.queue) >= maxSessionPuts {
		p.dropped++
		return
	}
	p.queue = append(p.queue, f)
	if !p.running {
		p.running = true
		go p.run(p.c.wg.Add())
		return
	}
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// run is the goroutine of the calls. When the application's code ends it
// (runtime.Goexit), a new goroutine makes the calls that wait.
func (p *sessionPuts) run(w *workers.Worker) {
	returned := false
	defer func() {
		p.c.wg.Done(w)
		p.mu.Lock()
		defer p.mu.Unlock()
		p.running = false
		if !returned && len(p.queue) > 0 && !p.closed {
			p.running = true
			go p.run(p.c.wg.Add())
		}
	}()
	for {
		p.mu.Lock()
		for len(p.queue) == 0 && !p.closed {
			p.mu.Unlock()
			<-p.wake
			p.mu.Lock()
		}
		if p.closed {
			p.mu.Unlock()
			returned = true
			return
		}
		f := p.queue[0]
		p.queue[0] = nil
		p.queue = p.queue[1:]
		p.mu.Unlock()
		if !w.App(func() { p.c.call("ClientSessionCache.Put", f) }) {
			// Shutdown stopped waiting: nothing more is called.
			returned = true
			return
		}
	}
}

// close stops the calls: those still queued are dropped and counted; a
// call in progress is not waited for here (Shutdown's Wait does).
func (p *sessionPuts) close() {
	p.mu.Lock()
	p.closed = true
	p.dropped += uint64(len(p.queue))
	p.queue = nil
	p.mu.Unlock()
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// droppedPuts returns the calls dropped.
func (p *sessionPuts) droppedPuts() uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.dropped
}

// tlsClock is Config.Time of one TLS connection with a ClientSessionCache:
// during the handshake, on the goroutine that dials, the application's
// clock; once freeze ran at the end of the handshake, the time that clock
// gave then plus the time elapsed since, without calling it: a session
// ticket after the handshake asks for the time on the session's reader.
type tlsClock struct {
	app    func() time.Time
	frozen atomic.Pointer[frozenClock]
}

type frozenClock struct {
	at    time.Time // the application's clock at freeze
	since time.Time // the local clock at freeze, for its monotonic reading
}

func (k *tlsClock) now() time.Time {
	if f := k.frozen.Load(); f != nil {
		return f.at.Add(time.Since(f.since))
	}
	return k.app()
}

// freeze ends the calls of the application's clock; nil does nothing.
func (k *tlsClock) freeze() {
	if k != nil {
		k.frozen.Store(&frozenClock{at: k.app(), since: time.Now()})
	}
}
