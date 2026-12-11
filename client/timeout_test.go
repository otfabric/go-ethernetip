// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
)

// ctxDialer waits for the end of its context and returns its error, as a
// dialer does whose target never answers.
type ctxDialer struct{}

func (ctxDialer) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// ctxIgnoringDialer ignores its context until release is closed, as a dialer
// does that does not honour cancellation.
type ctxIgnoringDialer struct{ release chan struct{} }

func (d ctxIgnoringDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	<-d.release
	return nil, errors.New("released")
}

// TestConnectTimeoutClassified: a Connect whose WithTimeout passes in the
// dial or in the TLS handshake fails with an error that matches both
// ErrConnectFailed and ErrTimeout, as one that passes in the
// RegisterSession exchange does; a cancellation is not a timeout.
func TestConnectTimeoutClassified(t *testing.T) {
	t.Run("dial", func(t *testing.T) {
		c, err := New("192.0.2.1:44818", WithDialer(ctxDialer{}), WithTimeout(50*time.Millisecond))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		// The dialer returns at once at its deadline; on a loaded machine it
		// may still be abandoned (100 ms later), with the same classes.
		err = c.Connect(context.Background())
		if !errors.Is(err, ethernetip.ErrConnectFailed) || !errors.Is(err, ethernetip.ErrTimeout) || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Connect = %v, want ErrConnectFailed, ErrTimeout and the deadline", err)
		}
	})
	t.Run("dial cancelled", func(t *testing.T) {
		c, err := New("192.0.2.1:44818", WithDialer(ctxDialer{}), WithTimeout(10*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(20*time.Millisecond, cancel)
		err = c.Connect(ctx)
		if !errors.Is(err, ethernetip.ErrConnectFailed) || errors.Is(err, ethernetip.ErrTimeout) {
			t.Fatalf("Connect = %v, want ErrConnectFailed and not ErrTimeout", err)
		}
	})
	// A dialer that ignores its context is abandoned 100 ms after it ended:
	// a timeout (the transport overran), wrapping the context's error.
	t.Run("dial abandoned", func(t *testing.T) {
		for _, cancelled := range []bool{false, true} {
			d := ctxIgnoringDialer{release: make(chan struct{})}
			c, err := New("192.0.2.1:44818", WithDialer(d), WithTimeout(50*time.Millisecond))
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			if cancelled {
				c.opts.timeout = 10 * time.Second
				time.AfterFunc(20*time.Millisecond, cancel)
			}
			err = c.Connect(ctx)
			cancel()
			close(d.release)
			_ = c.Close()
			want := context.DeadlineExceeded
			if cancelled {
				want = context.Canceled
			}
			if !errors.Is(err, ethernetip.ErrConnectFailed) || !errors.Is(err, ethernetip.ErrTimeout) || !errors.Is(err, want) {
				t.Errorf("cancelled %v: Connect = %v, want ErrConnectFailed, ErrTimeout and %v", cancelled, err, want)
			}
			if c.Abandoned() != 1 {
				t.Errorf("cancelled %v: Abandoned = %d, want 1: the dial", cancelled, c.Abandoned())
			}
		}
	})
	t.Run("TLS handshake", func(t *testing.T) {
		// A target that accepts and never answers the ClientHello.
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()
		held := make(chan net.Conn, 1)
		go func() {
			if conn, err := ln.Accept(); err == nil {
				held <- conn
			}
		}()
		defer func() {
			select {
			case conn := <-held:
				_ = conn.Close()
			default:
			}
		}()
		_, pool := selfSigned(t)
		c, err := New(ln.Addr().String(), WithTimeout(100*time.Millisecond),
			WithTLS(&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		err = c.Connect(context.Background())
		if !errors.Is(err, ethernetip.ErrConnectFailed) || !errors.Is(err, ethernetip.ErrTimeout) {
			t.Fatalf("Connect = %v, want ErrConnectFailed and ErrTimeout", err)
		}
	})
}
