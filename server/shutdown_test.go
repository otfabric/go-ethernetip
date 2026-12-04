// SPDX-License-Identifier: MIT

package server

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/implicit"
	"github.com/otfabric/go-ethernetip/internal/testenv"
)

// heldListener is an application's listener whose first Accept signals
// entered, ignores Close and, once release is closed, returns a
// connection whose other end it sends on accepted.
type heldListener struct {
	net.Listener
	entered, release chan struct{}
	accepted         chan net.Conn
	once             sync.Once
}

func (l *heldListener) Accept() (net.Conn, error) {
	first := false
	l.once.Do(func() { first = true })
	if !first {
		return l.Listener.Accept()
	}
	close(l.entered)
	<-l.release
	a, b := net.Pipe()
	l.accepted <- b
	return a, nil
}

// TestCloseAbandonsListenerAccept (C11, C7): past WithCloseTimeout,
// Server.Close returns while the Accept of the application's listener
// (UseListeners) blocks: Serve's goroutine is the only one left, it is
// counted (Abandoned), and the connection Accept returns afterwards is
// closed, not served.
func TestCloseAbandonsListenerAccept(t *testing.T) {
	const bound = 200 * time.Millisecond
	s, err := New(WithCloseTimeout(bound))
	if err != nil {
		t.Fatal(err)
	}
	ep, err := implicit.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ep.Close() })
	tl, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := &heldListener{Listener: tl, entered: make(chan struct{}), release: make(chan struct{}), accepted: make(chan net.Conn, 1)}
	if err := s.UseListeners(l, nil, ep); err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- s.Serve() }()
	<-l.entered
	start := time.Now()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if el := time.Since(start); el < bound || el > bound+testenv.LeakWait/2 {
		t.Errorf("Close returned after %v, bound %v", el, bound)
	}
	if n := s.Abandoned(); n != 1 {
		t.Errorf("Abandoned = %d, want 1", n)
	}
	_ = ep.Close()
	testenv.Abandoned(t, "server.(*heldListener).Accept")
	close(l.release)
	if err := <-served; !errors.Is(err, ethernetip.ErrClosed) {
		t.Errorf("Serve = %v, want ErrClosed", err)
	}
	peer := <-l.accepted
	_ = peer.SetReadDeadline(time.Now().Add(testenv.LeakWait))
	if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Errorf("connection accepted past the bound: read %v, want EOF", err)
	}
	testenv.NoGoroutine(t, "server.(*Server).serveConn")
}

// TestCloseAbandonsTLSHandshake (C11, C7): past WithCloseTimeout,
// Server.Close returns while a TLS callback of the handshake
// (GetCertificate) blocks: the session goroutine is the only one left, it
// is counted (Abandoned), and once the callback returns the connection is
// not served and no goroutine is left.
func TestCloseAbandonsTLSHandshake(t *testing.T) {
	const bound = 200 * time.Millisecond
	cert := selfSigned(t)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	s, served := serving(t, WithCloseTimeout(bound), WithTLS(&tls.Config{MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			close(entered)
			<-release
			return &cert, nil
		}}))
	pool := x509.NewCertPool()
	leaf, _ := x509.ParseCertificate(cert.Certificate[0])
	pool.AddCert(leaf)
	dialed := make(chan error, 1)
	go func() {
		c, err := tls.Dial("tcp4", s.Addr().String(), &tls.Config{RootCAs: pool, ServerName: "127.0.0.1"})
		if err == nil {
			_ = c.Close()
		}
		dialed <- err
	}()
	<-entered
	start := time.Now()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if el := time.Since(start); el < bound || el > bound+testenv.LeakWait/2 {
		t.Errorf("Close returned after %v, bound %v", el, bound)
	}
	expectServed(t, served)
	if n := s.Abandoned(); n != 1 {
		t.Errorf("Abandoned = %d, want 1", n)
	}
	// Close closed the connection under the handshake.
	if err := <-dialed; err == nil {
		t.Error("handshake completed after Close")
	}
	testenv.Abandoned(t, "server.TestCloseAbandonsTLSHandshake")
	unblock()
	testenv.NoGoroutine(t, "server.(*Server).serveConn")
}
