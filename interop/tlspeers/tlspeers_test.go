//go:build interop

// SPDX-License-Identifier: MIT

// Package tlspeers tests EtherNet/IP over TLS (TCP 2221, the transport of
// CIP Security) against independent implementations of what it combines,
// since none of the EtherNet/IP references of otfabric/ethernetip-interop
// implements it:
//
//   - OpenSSL's TLS, as a client (openssl s_client) carrying EtherNet/IP
//     packets built here to the library's server, and as a server (openssl
//     s_server) answering the library's client;
//   - Wireshark's dissector of EtherNet/IP over TLS (TCP 2221 is TLS, and
//     TLS on 2221 is EtherNet/IP: tls.port 2221 -> enip), through tshark
//     and the session keys of a library client against a library server.
//
// The tools are taken from PATH. A test whose tool is missing skips, unless
// ETHERNETIP_REQUIRE_TLS_PEERS is set (the interop workflow sets it), and
// then it fails.
package tlspeers

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/client"
	"github.com/otfabric/go-ethernetip/encap"
	"github.com/otfabric/go-ethernetip/server"
)

// requireTLSPeers turns a missing tool into a failure.
const requireTLSPeers = "ETHERNETIP_REQUIRE_TLS_PEERS"

var identity = cip.Identity{VendorID: 1, DeviceType: 0x0C, ProductCode: 7, Revision: cip.Revision{Major: 1, Minor: 2},
	SerialNumber: 0x2221, ProductName: "tls peer adapter"}

var versions = []struct {
	name    string
	version uint16
	flag    string
}{{"TLS1.2", tls.VersionTLS12, "-tls1_2"}, {"TLS1.3", tls.VersionTLS13, "-tls1_3"}}

// tool returns the path of name, or ends the test.
func tool(t *testing.T, name string) string {
	t.Helper()
	p, err := exec.LookPath(name)
	if err == nil {
		return p
	}
	if os.Getenv(requireTLSPeers) != "" {
		t.Fatalf("%s is set: %s not found: %v", requireTLSPeers, name, err)
	}
	t.Skipf("%s not found: %v", name, err)
	return ""
}

// openSSL returns the path of openssl, or ends the test: macOS has LibreSSL by that name,
// which knows neither -verify_ip nor an address with -accept.
func openSSL(t *testing.T) string {
	t.Helper()
	p := tool(t, "openssl")
	out, err := exec.Command(p, "version").Output()
	if err == nil && strings.HasPrefix(string(out), "OpenSSL ") {
		return p
	}
	if os.Getenv(requireTLSPeers) != "" {
		t.Fatalf("%s is set: %s is %q, not OpenSSL (%v)", requireTLSPeers, p, out, err)
	}
	t.Skipf("%s is %q, not OpenSSL (%v)", p, out, err)
	return ""
}

func ctxT(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// pki is a certificate authority and the certificates it issued, as files
// for OpenSSL and as values for crypto/tls.
type pki struct {
	dir  string
	ca   *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newPKI(t *testing.T) *pki {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "interop CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	p := &pki{dir: t.TempDir(), ca: ca, key: key, pool: x509.NewCertPool()}
	p.pool.AddCert(ca)
	writePEM(t, filepath.Join(p.dir, "ca.pem"), "CERTIFICATE", der)
	return p
}

func writePEM(t *testing.T, path, kind string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

// issue returns a certificate for cn and 127.0.0.1, and writes it and its
// key to <cn>.pem and <cn>.key.
func (p *pki) issue(t *testing.T, cn string, serial int64, usage x509.ExtKeyUsage) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage:    x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.ca, &key.PublicKey, p.key)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	writePEM(t, filepath.Join(p.dir, cn+".pem"), "CERTIFICATE", der)
	writePEM(t, filepath.Join(p.dir, cn+".key"), "PRIVATE KEY", kder)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func (p *pki) file(name string) string { return filepath.Join(p.dir, name) }

// startServer starts the library's server over TLS with the certificate
// cert, requiring a client certificate of the authority, and returns it
// and the peers its connection decisions saw.
func startServer(t *testing.T, p *pki, cert tls.Certificate, version uint16) (*server.Server, func() []server.Peer) {
	t.Helper()
	var mu sync.Mutex
	var peers []server.Peer
	s, err := server.New(server.WithIdentity(identity), server.WithIOAddress("127.0.0.1:0"),
		server.WithTLS(&tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAndVerifyClientCert,
			ClientCAs: p.pool, MinVersion: version, MaxVersion: version}),
		server.WithAuthorizer(func(_ context.Context, op server.Operation) error {
			if op.Kind == server.OpConnection {
				mu.Lock()
				peers = append(peers, op.Peer)
				mu.Unlock()
			}
			return nil
		}))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Listen("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Serve() }()
	t.Cleanup(func() {
		_ = s.Close()
		if err := <-done; !errors.Is(err, ethernetip.ErrClosed) {
			t.Errorf("Serve: %v", err)
		}
	})
	return s, func() []server.Peer {
		mu.Lock()
		defer mu.Unlock()
		return append([]server.Peer(nil), peers...)
	}
}

// process is an OpenSSL command with its standard input and output.
type process struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout *bufio.Reader
	stderr *bytes.Buffer
}

func start(t *testing.T, path string, args ...string) *process {
	t.Helper()
	cmd := exec.Command(path, args...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	p := &process{cmd: cmd, stdin: stdin, stdout: bufio.NewReader(stdout), stderr: &stderr}
	t.Cleanup(func() {
		_ = stdin.Close()
		_ = cmd.Process.Signal(syscall.SIGTERM)
		_ = cmd.Wait()
		if t.Failed() {
			t.Logf("%s stderr:\n%s", filepath.Base(path), stderr.String())
		}
	})
	return p
}

// read reads one encapsulation packet from the process within the
// context's deadline.
func (p *process) read(ctx context.Context, t *testing.T) encap.Packet {
	t.Helper()
	type result struct {
		pkt encap.Packet
		err error
	}
	ch := make(chan result, 1)
	go func() {
		pkt, _, err := encap.ReadPacket(p.stdout, nil, 65535+24)
		ch <- result{pkt, err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			t.Fatalf("read: %v", r.err)
		}
		return r.pkt
	case <-ctx.Done():
		t.Fatalf("read: %v", ctx.Err())
		return encap.Packet{}
	}
}

func (p *process) write(t *testing.T, pkt encap.Packet) {
	t.Helper()
	b, err := pkt.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.stdin.Write(b); err != nil {
		t.Fatal(err)
	}
}

func rrData(t *testing.T, cipMsg []byte) []byte {
	t.Helper()
	b, err := encap.RRData{Items: []encap.Item{{Type: encap.ItemNullAddress}, {Type: encap.ItemUnconnectedData, Data: cipMsg}}}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func cipOf(t *testing.T, pkt encap.Packet) []byte {
	t.Helper()
	d, err := encap.DecodeRRData(pkt.Data)
	if err != nil {
		t.Fatal(err)
	}
	it, ok := encap.Find(d.Items, encap.ItemUnconnectedData)
	if !ok {
		t.Fatalf("no unconnected data item in %+v", d.Items)
	}
	return it.Data
}

// TestOpenSSLClient: OpenSSL's TLS client, with a client certificate,
// carries RegisterSession, ListIdentity, SendRRData (Get_Attribute_Single
// of the product name) and UnRegisterSession, built here, to the library's
// server, which sees the client's certificate as verified.
func TestOpenSSLClient(t *testing.T) {
	openssl := openSSL(t)
	for _, v := range versions {
		t.Run(v.name, func(t *testing.T) {
			p := newPKI(t)
			s, peers := startServer(t, p, p.issue(t, "adapter", 2, x509.ExtKeyUsageServerAuth), v.version)
			p.issue(t, "operator", 3, x509.ExtKeyUsageClientAuth)
			ctx := ctxT(t)
			c := start(t, openssl, "s_client", "-connect", s.Addr().String(), v.flag, "-quiet",
				"-CAfile", p.file("ca.pem"), "-verify_return_error", "-verify_ip", "127.0.0.1",
				"-cert", p.file("operator.pem"), "-key", p.file("operator.key"))

			sc := [8]byte{'o', 'p', 'e', 'n', 's', 's', 'l', 1}
			c.write(t, encap.Packet{Header: encap.Header{Command: encap.CommandRegisterSession, Context: sc},
				Data: encap.Register{ProtocolVersion: encap.ProtocolVersion}.Encode()})
			reg := c.read(ctx, t)
			if reg.Command != encap.CommandRegisterSession || reg.Status != encap.StatusSuccess || reg.Session == 0 || reg.Context != sc {
				t.Fatalf("RegisterSession reply %+v", reg.Header)
			}

			c.write(t, encap.Packet{Header: encap.Header{Command: encap.CommandListIdentity}})
			li := c.read(ctx, t)
			items, err := encap.DecodeCPF(li.Data)
			if err != nil || li.Command != encap.CommandListIdentity || len(items) != 1 {
				t.Fatalf("ListIdentity reply %+v %v", li.Header, err)
			}
			id, err := encap.DecodeIdentityItem(items[0].Data)
			if err != nil || id.ProductName != identity.ProductName {
				t.Fatalf("ListIdentity %+v %v", id, err)
			}

			req, err := cip.Request{Service: cip.ServiceGetAttributeSingle, Path: cip.AttributePath(cip.ClassIdentity, 1, 7)}.Encode()
			if err != nil {
				t.Fatal(err)
			}
			sc[7] = 2
			c.write(t, encap.Packet{Header: encap.Header{Command: encap.CommandSendRRData, Session: reg.Session, Context: sc}, Data: rrData(t, req)})
			rr := c.read(ctx, t)
			if rr.Command != encap.CommandSendRRData || rr.Status != encap.StatusSuccess || rr.Context != sc {
				t.Fatalf("SendRRData reply %+v", rr.Header)
			}
			resp, err := cip.DecodeResponse(cipOf(t, rr))
			if err != nil || !resp.OK() || len(resp.Data) < 1 || string(resp.Data[1:]) != identity.ProductName {
				t.Fatalf("Get_Attribute_Single reply %+v %v", resp, err)
			}

			got := peers()
			if len(got) != 1 || !got[0].Verified() || got[0].TLS.Version != v.version ||
				got[0].TLS.VerifiedChains[0][0].Subject.CommonName != "operator" {
				t.Fatalf("server's view of the OpenSSL client %+v", got)
			}
			c.write(t, encap.Packet{Header: encap.Header{Command: encap.CommandUnRegisterSession, Session: reg.Session}})
		})
	}
}

// freePort returns a TCP port of 127.0.0.1 that was free a moment ago.
func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	return strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
}

// TestOpenSSLServer: the library's client, with a client certificate,
// against OpenSSL's TLS server, which requires and verifies it; the
// EtherNet/IP replies are built here and written through OpenSSL. The
// client sees OpenSSL's certificate as verified, and refuses a server it
// does not trust with a typed fact.
func TestOpenSSLServer(t *testing.T) {
	openssl := openSSL(t)
	for _, v := range versions {
		t.Run(v.name, func(t *testing.T) {
			p := newPKI(t)
			p.issue(t, "adapter", 2, x509.ExtKeyUsageServerAuth)
			op := p.issue(t, "operator", 3, x509.ExtKeyUsageClientAuth)
			ctx := ctxT(t)
			addr := net.JoinHostPort("127.0.0.1", freePort(t))
			srv := start(t, openssl, "s_server", "-accept", addr, v.flag, "-quiet", "-naccept", "1",
				"-cert", p.file("adapter.pem"), "-key", p.file("adapter.key"),
				"-CAfile", p.file("ca.pem"), "-Verify", "1", "-verify_return_error")

			// The target's side: answer what the client sends.
			const handle = 0x2221
			served := make(chan []encap.Command, 1)
			go func() {
				var cmds []encap.Command
				defer func() { served <- cmds }()
				for {
					pkt, _, err := encap.ReadPacket(srv.stdout, nil, 65535+24)
					if err != nil {
						return
					}
					cmds = append(cmds, pkt.Command)
					switch pkt.Command {
					case encap.CommandRegisterSession:
						pkt.Session = handle
						b, _ := pkt.Encode()
						_, _ = srv.stdin.Write(b)
					case encap.CommandSendRRData:
						resp, _ := cip.Response{Service: cip.ServiceGetAttributeSingle,
							Data: append([]byte{byte(len("openssl"))}, "openssl"...)}.Encode()
						d, _ := encap.RRData{Items: []encap.Item{{Type: encap.ItemNullAddress},
							{Type: encap.ItemUnconnectedData, Data: resp}}}.Encode()
						b, _ := encap.Packet{Header: encap.Header{Command: encap.CommandSendRRData, Session: handle, Context: pkt.Context}, Data: d}.Encode()
						_, _ = srv.stdin.Write(b)
					case encap.CommandUnRegisterSession:
						return
					default:
					}
				}
			}()

			cfg := &tls.Config{RootCAs: p.pool, Certificates: []tls.Certificate{op}, MinVersion: v.version, MaxVersion: v.version}
			var c *client.Client
			var err error
			for deadline := time.Now().Add(10 * time.Second); ; {
				// OpenSSL listens a moment after it started.
				c, err = client.Dial(ctx, addr, client.WithTLS(cfg))
				var op *net.OpError
				if err == nil || !errors.As(err, &op) || op.Op != "dial" || time.Now().After(deadline) {
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			if err != nil {
				t.Fatal(err)
			}
			if c.Session() != handle {
				t.Fatalf("session %#x", c.Session())
			}
			st := c.TLS()
			if st == nil || st.Version != v.version || len(st.VerifiedChains) == 0 || st.VerifiedChains[0][0].Subject.CommonName != "adapter" {
				t.Fatalf("client's view of OpenSSL %+v", st)
			}
			val, err := c.GetAttributeSingle(ctx, cip.ClassIdentity, 1, 7)
			if err != nil || string(val[1:]) != "openssl" {
				t.Fatalf("Get_Attribute_Single through OpenSSL %q %v", val, err)
			}
			if err := c.Close(); err != nil {
				t.Fatal(err)
			}
			want := []encap.Command{encap.CommandRegisterSession, encap.CommandSendRRData, encap.CommandUnRegisterSession}
			if got := <-served; fmt.Sprint(got) != fmt.Sprint(want) {
				t.Fatalf("OpenSSL received %v, want %v", got, want)
			}

			// A second OpenSSL server whose certificate the client does not
			// trust: the handshake fails, a typed fact.
			other := newPKI(t)
			other.issue(t, "adapter", 2, x509.ExtKeyUsageServerAuth)
			addr2 := net.JoinHostPort("127.0.0.1", freePort(t))
			start(t, openssl, "s_server", "-accept", addr2, v.flag, "-quiet", "-naccept", "1",
				"-cert", other.file("adapter.pem"), "-key", other.file("adapter.key"))
			var mu sync.Mutex
			var evs []client.SecurityEvent
			for deadline := time.Now().Add(10 * time.Second); ; {
				_, err = client.Dial(ctx, addr2, client.WithTLS(cfg), client.WithSecurityEvents(func(e client.SecurityEvent) {
					mu.Lock()
					evs = append(evs, e)
					mu.Unlock()
				}))
				var op *net.OpError
				if !errors.As(err, &op) || op.Op != "dial" || time.Now().After(deadline) {
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			var cve *tls.CertificateVerificationError
			mu.Lock()
			defer mu.Unlock()
			if err == nil || len(evs) != 1 || evs[0].Kind != client.EventHandshakeFailed || !errors.As(evs[0].Err, &cve) {
				t.Fatalf("untrusted OpenSSL server: %v, events %+v", err, evs)
			}
		})
	}
}

// recorder records the bytes of a TCP connection in both directions, in
// the order the client saw them.
type recorder struct {
	mu   sync.Mutex
	segs []segment
}

type segment struct {
	toServer bool
	data     []byte
}

func (r *recorder) add(toServer bool, b []byte) {
	if len(b) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.segs = append(r.segs, segment{toServer, append([]byte(nil), b...)})
}

type recordingConn struct {
	net.Conn
	r *recorder
}

func (c recordingConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.r.add(false, b[:n])
	return n, err
}

func (c recordingConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.r.add(true, b[:n])
	return n, err
}

type recordingDialer struct{ r *recorder }

func (d recordingDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return recordingConn{c, d.r}, nil
}

// writePcap writes the recorded connection as an Ethernet/IPv4/TCP capture
// between 10.0.0.1:50000 and 10.0.0.2:2221, with its handshake and
// segments of at most 1400 octets.
func writePcap(path string, segs []segment) error {
	var b bytes.Buffer
	hdr := make([]byte, 24)
	binary.LittleEndian.PutUint32(hdr[0:], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(hdr[4:], 2)
	binary.LittleEndian.PutUint16(hdr[6:], 4)
	binary.LittleEndian.PutUint32(hdr[16:], 65535)
	binary.LittleEndian.PutUint32(hdr[20:], 1) // Ethernet
	b.Write(hdr)
	cli, srv := [4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}
	seq := map[bool]uint32{true: 1000, false: 5000} // by toServer
	ts := uint32(1)
	frame := func(toServer bool, flags byte, payload []byte) {
		src, dst, sport, dport := cli, srv, uint16(50000), uint16(encap.SecurePort)
		if !toServer {
			src, dst, sport, dport = srv, cli, dport, sport
		}
		tcp := make([]byte, 20, 20+len(payload))
		binary.BigEndian.PutUint16(tcp[0:], sport)
		binary.BigEndian.PutUint16(tcp[2:], dport)
		binary.BigEndian.PutUint32(tcp[4:], seq[toServer])
		if flags&0x10 != 0 {
			binary.BigEndian.PutUint32(tcp[8:], seq[!toServer])
		}
		tcp[12] = 5 << 4
		tcp[13] = flags
		binary.BigEndian.PutUint16(tcp[14:], 65535)
		tcp = append(tcp, payload...)
		pseudo := append(append(append([]byte{}, src[:]...), dst[:]...), 0, 6, byte(len(tcp)>>8), byte(len(tcp)))
		binary.BigEndian.PutUint16(tcp[16:], checksum(append(pseudo, tcp...)))
		ip := make([]byte, 20)
		ip[0] = 0x45
		binary.BigEndian.PutUint16(ip[2:], uint16(20+len(tcp)))
		ip[8], ip[9] = 64, 6
		copy(ip[12:], src[:])
		copy(ip[16:], dst[:])
		binary.BigEndian.PutUint16(ip[10:], checksum(ip))
		eth := []byte{2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0}
		if !toServer {
			eth = []byte{2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 8, 0}
		}
		pkt := append(append(eth, ip...), tcp...)
		rec := make([]byte, 16)
		binary.LittleEndian.PutUint32(rec[0:], ts)
		binary.LittleEndian.PutUint32(rec[8:], uint32(len(pkt)))
		binary.LittleEndian.PutUint32(rec[12:], uint32(len(pkt)))
		ts++
		b.Write(rec)
		b.Write(pkt)
		seq[toServer] += uint32(len(payload))
		if flags&0x02 != 0 {
			seq[toServer]++
		}
	}
	frame(true, 0x02, nil)  // SYN
	frame(false, 0x12, nil) // SYN, ACK
	frame(true, 0x10, nil)  // ACK
	for _, s := range segs {
		for d := s.data; len(d) > 0; {
			n := min(len(d), 1400)
			frame(s.toServer, 0x18, d[:n]) // PSH, ACK
			d = d[n:]
		}
	}
	return os.WriteFile(path, b.Bytes(), 0o600)
}

func checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xFFFF + sum>>16
	}
	return ^uint16(sum)
}

// TestWiresharkDissects: Wireshark's dissector, given the session keys,
// decrypts a session of the library's client with the library's server on
// TCP 2221 and decodes it as EtherNet/IP and CIP, without a malformed or
// unknown packet: RegisterSession, ListIdentity, SendRRData, a Class 3
// connection's Forward_Open, SendUnitData and Forward_Close, and
// UnRegisterSession, in both directions.
func TestWiresharkDissects(t *testing.T) {
	tshark := tool(t, "tshark")
	for _, v := range versions {
		t.Run(v.name, func(t *testing.T) {
			p := newPKI(t)
			s, _ := startServer(t, p, p.issue(t, "adapter", 2, x509.ExtKeyUsageServerAuth), v.version)
			op := p.issue(t, "operator", 3, x509.ExtKeyUsageClientAuth)
			keys, err := os.Create(p.file("keys.log"))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = keys.Close() }()
			rec := &recorder{}
			ctx := ctxT(t)
			c, err := client.Dial(ctx, s.Addr().String(), client.WithDialer(recordingDialer{rec}), client.WithTLS(&tls.Config{
				RootCAs: p.pool, Certificates: []tls.Certificate{op}, MinVersion: v.version, MaxVersion: v.version, KeyLogWriter: keys}))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.ListIdentity(ctx); err != nil {
				t.Fatal(err)
			}
			if _, err := c.GetAttributeSingle(ctx, cip.ClassIdentity, 1, 7); err != nil {
				t.Fatal(err)
			}
			conn, err := c.OpenConnection(ctx, client.ConnectionOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := conn.Do(ctx, cip.Request{Service: cip.ServiceGetAttributeSingle, Path: cip.AttributePath(cip.ClassIdentity, 1, 1)}); err != nil {
				t.Fatal(err)
			}
			if err := conn.Shutdown(ctx); err != nil {
				t.Fatal(err)
			}
			if err := c.Close(); err != nil {
				t.Fatal(err)
			}
			rec.mu.Lock()
			segs := append([]segment(nil), rec.segs...)
			rec.mu.Unlock()
			pcap := p.file("session.pcap")
			if err := writePcap(pcap, segs); err != nil {
				t.Fatal(err)
			}

			// The fields are read from stdout only: tshark writes its own
			// diagnostics to stderr (tshark 5.0 reports a missing JSON
			// dictionary on every run), which are not dissection results.
			var stderr strings.Builder
			cmd := exec.CommandContext(ctx, tshark, "-n", "-r", pcap, "-o", "tls.keylog_file:"+p.file("keys.log"),
				"-Y", "enip", "-T", "fields", "-E", "separator=;", "-E", "occurrence=a", "-E", "aggregator=,",
				"-e", "tcp.srcport", "-e", "enip.command", "-e", "enip.status", "-e", "cip.service",
				"-e", "cip.genstat", "-e", "cip.id.product_name", "-e", "enip.lir.name", "-e", "_ws.malformed", "-e", "_ws.expert.severity")
			cmd.Stderr = &stderr
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("tshark: %v\n%s%s", err, out, stderr.String())
			}
			commands := map[string]int{}
			services := map[string]bool{}
			names := map[string]bool{}
			for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
				f := strings.Split(line, ";")
				if len(f) != 9 {
					t.Fatalf("tshark line %q", line)
				}
				if f[7] != "" {
					t.Errorf("malformed: %q", line)
				}
				if f[2] != "" && f[2] != "0x00000000" && f[2] != "0" {
					t.Errorf("encapsulation status: %q", line)
				}
				commands[f[1]]++
				for _, sv := range strings.Split(f[3], ",") {
					if sv != "" {
						services[sv] = true
					}
				}
				for _, n := range []string{f[5], f[6]} {
					if n != "" {
						names[n] = true
					}
				}
			}
			t.Logf("tshark: %d EtherNet/IP packets; commands %v; CIP services %v; names %v", len(strings.Split(strings.TrimSpace(string(out)), "\n")), commands, keysOf(services), keysOf(names))
			for cmd, want := range map[encap.Command]int{encap.CommandRegisterSession: 2, encap.CommandListIdentity: 2,
				encap.CommandSendRRData: 6, encap.CommandSendUnitData: 2, encap.CommandUnRegisterSession: 1} {
				key := fmt.Sprintf("0x%04x", uint16(cmd))
				if commands[key] != want {
					t.Errorf("command %s: %d packets, want %d (all: %v)", cmd, commands[key], want, commands)
				}
			}
			if !names[identity.ProductName] {
				t.Errorf("product name %q not decoded: %v", identity.ProductName, keysOf(names))
			}
			// Get_Attribute_Single, Forward_Open and Forward_Close, and their
			// replies.
			for _, sv := range []string{"0x0e", "0x8e", "0x54", "0xd4", "0x4e", "0xce"} {
				if !services[sv] {
					t.Errorf("CIP service %s not decoded: %v", sv, keysOf(services))
				}
			}

			// Without the keys nothing is EtherNet/IP: the session was
			// encrypted.
			stderr.Reset()
			cmd = exec.CommandContext(ctx, tshark, "-n", "-r", pcap, "-Y", "enip || cip", "-T", "fields", "-e", "frame.number")
			cmd.Stderr = &stderr
			plain, err := cmd.Output()
			if err != nil || strings.TrimSpace(string(plain)) != "" {
				t.Fatalf("without the keys: %v\n%s%s", err, plain, stderr.String())
			}
		})
	}
}

func keysOf(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
