// SPDX-License-Identifier: MIT

package e2e

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/client"
	"github.com/otfabric/go-ethernetip/server"
)

// testCA is a certificate authority of a test: it issues the server's and
// the clients' certificates.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newTestCA(t testing.TB) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &testCA{cert: cert, key: key, pool: pool}
}

// issue returns a certificate for cn (and 127.0.0.1) with the usage given.
func (ca *testCA) issue(t testing.TB, cn string, serial int64, usage x509.ExtKeyUsage) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage:    x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// TestMutualTLS: EtherNet/IP over TLS with certificates on both sides.
// The server's decisions see the client's verified certificate and admit
// by its subject; the client sees the server's verified certificate; a
// client without a certificate, or with one of another authority, fails
// the handshake on both sides as typed facts; TLS 1.2 and 1.3.
func TestMutualTLS(t *testing.T) {
	for _, v := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		t.Run(tls.VersionName(v), func(t *testing.T) { testMutualTLS(t, v) })
	}
}

func testMutualTLS(t *testing.T, version uint16) {
	ca := newTestCA(t)
	var mu sync.Mutex
	var decided []server.Peer
	var events []server.SecurityEvent
	// The policy admits connections whose verified certificate names the
	// operator: an identity established cryptographically.
	policy := func(_ context.Context, op server.Operation) error {
		mu.Lock()
		decided = append(decided, op.Peer)
		mu.Unlock()
		if !op.Peer.Verified() || op.Peer.TLS.VerifiedChains[0][0].Subject.CommonName != "operator" {
			return errors.New("not the operator")
		}
		return nil
	}
	a := startAdapter(t, server.WithTLS(&tls.Config{
		Certificates: []tls.Certificate{ca.issue(t, "adapter", 2, x509.ExtKeyUsageServerAuth)},
		ClientAuth:   tls.RequireAndVerifyClientCert, ClientCAs: ca.pool,
		MinVersion: version, MaxVersion: version,
	}), server.WithAuthorizer(policy), server.WithSecurityEvents(func(e server.SecurityEvent) {
		mu.Lock()
		events = append(events, e)
		mu.Unlock()
	}))
	ctx := ctxT(t)
	clientCfg := func(certs ...tls.Certificate) *tls.Config {
		return &tls.Config{RootCAs: ca.pool, Certificates: certs, MinVersion: version, MaxVersion: version}
	}

	op := dial(t, a.addr, client.WithTLS(clientCfg(ca.issue(t, "operator", 3, x509.ExtKeyUsageClientAuth))))
	if id, err := op.Identity(ctx); err != nil || id.ProductName != testIdentity.ProductName {
		t.Fatalf("identity over mutual TLS %+v %v", id, err)
	}
	st := op.TLS()
	if st == nil || st.Version != version || len(st.VerifiedChains) == 0 || st.VerifiedChains[0][0].Subject.CommonName != "adapter" {
		t.Fatalf("client's view of the server %+v", st)
	}
	mu.Lock()
	first := decided[0]
	mu.Unlock()
	if !first.Verified() || first.Conn == 0 || first.TLS.Version != version {
		t.Fatalf("server's view of the operator %+v", first)
	}

	// A verified certificate the policy does not admit: refused after the
	// handshake, by the decision.
	_, err := client.Dial(ctx, a.addr, client.WithTLS(clientCfg(ca.issue(t, "viewer", 4, x509.ExtKeyUsageClientAuth))),
		client.WithTimeout(2*time.Second))
	if !errors.Is(err, ethernetip.ErrConnectFailed) {
		t.Fatalf("viewer: %v", err)
	}

	// No certificate, or one of another authority: the handshake fails,
	// a typed fact on both sides.
	other := newTestCA(t)
	for name, cfg := range map[string]*tls.Config{
		"no certificate":    clientCfg(),
		"another authority": clientCfg(other.issue(t, "operator", 5, x509.ExtKeyUsageClientAuth)),
	} {
		var cev []client.SecurityEvent
		var cmu sync.Mutex
		_, err := client.Dial(ctx, a.addr, client.WithTLS(cfg), client.WithTimeout(2*time.Second),
			client.WithSecurityEvents(func(e client.SecurityEvent) { cmu.Lock(); cev = append(cev, e); cmu.Unlock() }))
		if !errors.Is(err, ethernetip.ErrConnectFailed) {
			t.Fatalf("%s: %v", name, err)
		}
		if version == tls.VersionTLS12 {
			// In TLS 1.2 the client learns of the refusal in the handshake;
			// in 1.3 it may only learn of it at its first read.
			cmu.Lock()
			if len(cev) != 1 || cev[0].Kind != client.EventHandshakeFailed {
				t.Errorf("%s: client events %+v", name, cev)
			}
			cmu.Unlock()
		}
	}
	eventually(t, 5*time.Second, "server handshake failures", func() bool {
		mu.Lock()
		defer mu.Unlock()
		n := 0
		for _, e := range events {
			if e.Kind == server.EventHandshakeFailed && e.Peer.Conn != 0 && e.Peer.TLS == nil {
				n++
			}
		}
		return n == 2
	})

	// The operator's session still works.
	if _, err := op.GetAttributeSingle(ctx, cip.ClassIdentity, 1, 7); err != nil {
		t.Fatal(err)
	}
}
