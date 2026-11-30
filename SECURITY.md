# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `go-ethernetip`, please report
it responsibly. **Do not open a public GitHub issue for security
vulnerabilities.** Email **security@otfabric.io**, or open a private
advisory on GitHub (the [Security](https://github.com/otfabric/go-ethernetip/security)
tab → **Advisories** → **Report a vulnerability**), with a description, the
steps to reproduce (ideally a minimal program or test), the affected
versions and the impact you see.

We acknowledge reports within 48 hours and aim to provide a fix or
mitigation within 7 days for critical issues.

## Supported Versions

| Version | Supported |
|---------|-----------|
| Latest release | Yes |
| Older releases | No |

## Security Considerations

### EtherNet/IP without protection

Plain EtherNet/IP has no authentication and no encryption. Anyone who can
reach a target on TCP 44818 can read and write its attributes and open I/O
connections that drive outputs; anyone who can send UDP datagrams to port
2222 from the originator's address with a fresher sequence number can
replace output data; anyone on the path can read and alter the traffic.

- **Keep EtherNet/IP on isolated, trusted networks** (cell/area zones);
  never expose 44818 or 2222 to the Internet.
- **Use EtherNet/IP over TLS** for explicit messaging across untrusted
  networks (`client.WithTLS`, `server.WithTLS`, port 2221), or a VPN.
  I/O (UDP) has no protection in this library: DTLS is not implemented,
  and the I/O connections a Forward_Open over TLS opens still run on UDP
  2222 in the clear (refuse them with `server.WithAuthorizer` where that
  matters).
- The server checks the source **address** of O->T datagrams (not the
  port: originators send from any port). That stops other hosts, not
  spoofing on the same network.

### TLS

`WithTLS` takes a standard `*tls.Config`, used as given. Set `MinVersion`
to TLS 1.2 or later; for mutual authentication set `ClientAuth:
tls.RequireAndVerifyClientCert` with `ClientCAs` on the server and
`Certificates` on the client. This is the TLS transport of CIP Security;
the CIP Security objects (0x5D, 0x5E, 0x5F) and their configuration are not
implemented, and the library makes no CIP Security conformance claim.

Certificate verification is `crypto/tls`'s, as configured: the library
adds none and skips none. What each side learns of the other, and how:

| Side | Where | Verified cryptographically | Claimed |
|---|---|---|---|
| server | `server.Peer.TLS` in every decision, request handler and security event after the handshake; `Peer.Verified()` | the client's certificate, when `VerifiedChains` is not empty (`ClientAuth: tls.RequireAndVerifyClientCert`, or `VerifyClientCertIfGiven` with a certificate) | `PeerCertificates` without `VerifiedChains` (`RequireAnyClientCert`) |
| client | `Client.TLS()` while connected | the target's certificate against `RootCAs` and `ServerName` (the host dialed when it is empty), unless `InsecureSkipVerify` | `PeerCertificates` with `InsecureSkipVerify` and no verification of the application's |

A handshake that fails is a typed fact on both sides
(`server.EventHandshakeFailed`, keyed by `Peer.Conn` and the address;
`client.EventHandshakeFailed`, keyed by the target), and nothing of
EtherNet/IP is read or sent on that connection. The server ends a handshake
that has not completed after 10 seconds, and its connection's place is
freed at once. With `WithTLS` the server opens no UDP socket on the TLS
port: IANA registers UDP 2221 for EtherNet/IP over DTLS, which is not
implemented, so plain ListIdentity is served over the TLS connection only
(`server.UseListeners` takes a UDP socket of the application's, for
example on 44818, where plain discovery is wanted).

Evidence: the end-to-end suite runs mutual TLS 1.2 and 1.3 between the
library's ends; `interop/tlspeers` runs the library's server against
OpenSSL's TLS client, its client against OpenSSL's TLS server, and has
Wireshark's dissector decrypt and decode a session on 2221 as EtherNet/IP
([INTEROPERABILITY.md](INTEROPERABILITY.md)). No EtherNet/IP stack that
implements CIP Security is among the references.

### Application-defined enforcement

EtherNet/IP has no access control of its own: the server serves every peer
that reaches it. `server.WithAuthorizer(f)` makes it ask the application
before each operation; it is supplemental (asked after the checks of the
encapsulation protocol, the Connection Manager and the server's limits,
which still apply) and can only refuse what they allow. Without it the
server behaves as before.

| Decision (`OperationKind`) | Asked | Input | Refused with | Grants |
|---|---|---|---|---|
| `OpConnection` | after the TLS handshake, before anything is read | `Peer` (`Conn`, `Remote`, `TLS`) | the connection is closed | the TCP connection |
| `OpRegisterSession` | after the protocol's checks, before the session is registered | `Peer`, the packet number | encapsulation status 0x0002, the answer of a full table | the session until UnRegisterSession, the connection's end or the inactivity timeout |
| `OpDiscovery` | ListIdentity, ListServices, ListInterfaces over TCP and UDP | `Peer`, `Command` | 0x0001 over TCP; no answer over UDP | that answer |
| `OpRequest` | every explicit request the Message Router hands to an object or the symbol handler: sent alone (SendRRData, or SendUnitData on a Class 3 connection) or carried (each service of a Multiple Service Packet, the request of an Unconnected_Send: `Via`); the carriers are asked first | service, path, data (copies), class, instance, attribute, symbolic, connection | general status 0x0F (privilege violation); within a Multiple Service Packet the other services go on | that request |
| `OpForwardOpen` | Forward_Open and Large_Forward_Open after the Connection Manager's checks, before the connection is registered, an output claimed or configuration data written | `ConnectionRequest`: class, ownership (exclusive owner, input-only, listen-only, explicit), assemblies, configuration data, RPIs, multicast, the decoded request | 0x0F with the triad, counted among other rejects | the CIP connection until Forward_Close, its timeout, its session's end (Class 3) or Close |
| `OpForwardClose` | a Forward_Close of an existing connection of the originator | the connection | 0x0F with the triad | that close |

A `*server.RefusalError` selects another answer (a CIP status and extended
status, or an encapsulation status). Every decision runs on the goroutine of
the TCP connection the operation arrived on, as the request handlers do (a
UDP discovery on the UDP goroutine): while it runs, that connection's next
packets wait and the others go on. Its context is canceled when the server
closes or the connection ends (`Server.Disconnect`); an allow returned after
that refuses (`server.ErrDecisionEnded`), and so do a panic and
`runtime.Goexit` (the packet in hand is then not answered). Not asked: NOP,
UnRegisterSession, packets the protocol refuses, CIP messages that do not
decode, classes the server does not have, a repeated Class 3 request
(answered with the previous reply) and the I/O datagrams of an open
connection, which its Forward_Open decided (see
[docs/LIMITATIONS.md](docs/LIMITATIONS.md)). `Server.Disconnect` and
`Server.CloseConnection` end what was granted.

**Identity.** `server.Peer` says how each part is known: `Conn` is a number
the server assigns to the TCP connection (a key, not an identity); `Remote`
is the network address (unauthenticated); `Session` is the handle the
server chose (it identifies the connection only); `TLS` is the TLS state,
and `Peer.Verified()` is true only when the configuration verified the
peer's certificate (`tls.RequireAndVerifyClientCert`). The CIP triad of a
Forward_Open is claimed by the originator. Request handlers get the same
`Peer` (`Request.Peer`, `server.PeerOf(ctx)`), as do the `logix.TagServer`
checks, which are asked after the Authorizer.

**Originator side.** Three local allow-lists restrict what a client sends,
so that a deployment states in one place what its tools and scanners may
issue. Each is unset by default (everything is sent, as before); set with
an empty list it allows nothing of its kind. A refusal is decided before
anything is sent, returns a `*client.RefusedError` that matches
`ethernetip.ErrRefused` (with no `RequestMetrics` report), and is reported
to `client.WithSecurityEvents` on the goroutine that tried to send.

| Allow-list | Checked | Refused |
|---|---|---|
| `WithAllowedCommands` | the encapsulation commands a client sends: RegisterSession (`Connect`, `Dial`, auto-reconnect), UnRegisterSession (`Close`), ListIdentity, ListServices, ListInterfaces (the `Client` methods), SendRRData (every unconnected request, Forward_Open and Forward_Close included), SendUnitData (the requests of a Class 3 `Conn`) | the call fails, nothing is dialed or written; a refused RegisterSession also matches `ErrConnectFailed`; `Close` closes the TCP connection without UnRegisterSession and returns nil |
| `WithAllowedServices` | every CIP service sent, and those a Multiple Service Packet or an Unconnected_Send carries | the request fails |
| `WithAllowedConnections` | every Forward_Open and Large_Forward_Open sent or carried: Class 3 (`OpenConnection`), the scanner's I/O connections, any other; its connection path's logical and symbolic segments (class, configuration instance, connection points, symbols) against the list; route, electronic key, network and data segments are not compared | the connection is not opened; `scanner.Open` fails with the error |

A carrier, an embedded request or a Forward_Open that a list must look into
and that does not decode is refused, and so are requests carried eight or
more deep. The lists are fixed at construction and checked once per
packet the client would send; an I/O connection is checked once, at its
Forward_Open (and each reopening), and its cyclic datagrams cost nothing
more: a connection the list allows is the decision for all of them. Not
covered: `client.Discover` and the package function `client.ListIdentity`
(ListIdentity over UDP, without a `Client`), and Forward_Close, which ends
a connection. They are guards for the originator's own code, not access
control: the target decides what it serves.

### Security events

`server.WithSecurityEvents(f)` reports typed facts (`server.SecurityEvent`):
connections refused, handshakes failed, connections opened and closed,
sessions registered and refused, decisions, malformed input, limits reached,
Forward_Opens refused, CIP connections opened and closed, and application
code that ended a server goroutine. Each names its stage (a decision is not
the answer sent) and carries keys (`Peer.Conn`, `Packet`, the connection
triad) that join it to the decisions and requests of the same connection. f
runs synchronously and cannot change what the server does; unset, the
events cost nothing (allocation tests pin it). See
[OBSERVABILITY.md](OBSERVABILITY.md).

### Writes and resets

The library sends what it is asked to; it has no notion of a safe write.
Applications and tools should confirm writes, resets and I/O connections
that drive outputs (ethernetipctl requires `--yes`). An exclusive owner
connection replaces the outputs of the device: open one only where you own
the process.

### Resource limits

The server bounds what a peer can make it hold:

- packets above `WithMaxPacket` (4096 octets by default) close the
  session; sessions are limited by `WithMaxSessions` (64), connections by
  `WithMaxConnections` (128), and per originator address by
  `WithMaxConnectionsPerOriginator` (off by default); a connection whose
  TLS handshake fails frees its place at once; Class 3 replies are bounded
  by the connection's T->O size and unconnected replies by the
  encapsulation packet, and Multiple Service Packet, Get_Attribute_List and
  Get_Attributes_All stop with 0x11 as soon as the reply being built
  exceeds that bound; idle TCP connections close after the encapsulation
  inactivity timeout (120 s);
- every count in a message (items, services, segments, attributes, tag
  list entries) is checked against the octets that carry it before memory
  is allocated, and bounded; allocation-budget tests state what the
  largest inputs cost (TESTING.md), and the fuzz targets found two
  defects fixed before the first release (a crash on a malformed Multiple
  Service Packet, unbounded recursion in a self-referencing Logix
  template);
- the scanner refuses a Forward_Open reply whose T->O actual packet
  interval is 0, whose O->T actual packet interval is below a quarter of
  the O->T RPI or below 100 µs (the RPI itself when that is shorter), or
  whose O->T connection ID is 0, and closes that connection at the
  target; the two floors are `IOConfig.OTAPIDivisor` and
  `IOConfig.MinOTAPI`, which lower, raise or disable them, and an O->T
  interval of 0 is refused in any case; O->T data goes to the target's
  address, whatever address the reply's Sockaddr Info O->T item names;
- `eds.Parse` reads at most 16 MiB, 16384 sections, 262144 entries, 4096
  fields per entry and 1048576 fields in all;
- replies are written with a deadline, so a peer that stops reading loses
  its session instead of blocking the server;
- I/O datagrams from other addresses, of the wrong size, with old
  sequence numbers or unknown connection IDs are dropped (and counted).

### Application code that does not return

A handler, callback, metrics hook, decision or state handler that panics is
recovered and logged; one that calls `runtime.Goexit` ends the library
goroutine it runs on, which no recover stops. The library defers its
cleanup and continues the work of its shared goroutines on new ones: a
server connection goes on (the packet in hand is not answered), the I/O
endpoint receives the next datagram, an I/O connection produces and watches
on, the client's reader reads on and its `Close` returns, the scanner
reconnects or finishes, and a Forward_Open whose configuration `OnWrite`
ended leaves no connection behind (`ethernetip.ErrCallbackExited`).

### Dependencies

`go-ethernetip` has **no dependencies** outside the Go standard library.
`make vuln` runs govulncheck; CI runs it on every pull request.
