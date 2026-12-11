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
