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
  Enabling TLS protects the explicit messages of that one connection and
  nothing else: I/O (UDP) has no protection in this library, and TLS does
  not turn plain EtherNet/IP off ([below](#tls-support-is-not-cip-security)).
- The server checks the source **address** of O->T datagrams (not the
  port: originators send from any port). That stops other hosts, not
  spoofing on the same network.

### TLS support is not CIP Security

The library supports **EtherNet/IP over TLS**: the encapsulation protocol,
unchanged, inside a TLS stream on TCP 2221, for explicit messaging. It
does **not** support CIP Security, and nothing in it should be read as a
claim that it does. Four things are distinct:

| Term | Meaning here | Status |
|---|---|---|
| TLS support | Sessions, ListIdentity/ListServices/ListInterfaces over the TLS connection, unconnected requests and Class 3 connections over TLS on TCP 2221 (`client.WithTLS`, `server.WithTLS`), with `crypto/tls` as the application configures it | **Implemented**; TLS 1.2 and 1.3 against OpenSSL in both roles, the stream decoded by Wireshark; no EtherNet/IP peer that implements CIP Security has been tested |
| Secure-only operation | A device or originator that exchanges nothing in clear: no plain encapsulation on TCP or UDP 44818, no cleartext Class 0/1 I/O on UDP 2222, no plain UDP discovery | **The application's deployment choice**: there is no switch for it. With the library as it is, it means no Class 0/1 I/O at all ([how](#secure-only-operation)) |
| Mixed operation | TLS on 2221 for originators that use it, plain EtherNet/IP on 44818 (and cleartext I/O) for those that do not | **The application's deployment choice**: two servers ([how](#mixed-operation)) |
| Full CIP Security profile | What ODVA's CIP Security specification (Volume 8) requires of a device or originator: DTLS for I/O and UDP messaging, the CIP Security (0x5D), EtherNet/IP Security (0x5E) and Certificate Management (0x5F) objects and their configuration, the profile's restrictions on protocol versions, cipher suites and authentication (certificates, pre-shared keys), and its rules on what may still be done in clear | **Not implemented**; Volume 8 is not available to this project ([docs/STANDARDS.md](docs/STANDARDS.md#cip-security)), and the library makes no CIP Security conformance claim |

#### What enabling TLS does, and does not do

At this version (pinned by `TestTLSDeploymentModes` in `e2e/tls_test.go`):

- **Server.** `server.WithTLS` makes that server's TCP listener a TLS
  listener (port 2221 when the address passed to `Listen` has none) and
  makes `Listen` open no UDP socket on that port. Nothing else changes:
  `Listen` still opens the server's I/O endpoint (UDP 2222 of the same
  host, or `WithIOAddress`), a Forward_Open of a Class 0/1 connection that
  arrives over TLS is accepted like any other, and that connection's
  datagrams run on the I/O endpoint **in clear**. A server with `WithTLS`
  does not listen on 44818 itself, but `WithTLS` does not stop, refuse or
  affect any other server the application runs on 44818 or elsewhere:
  nothing in the library turns plain EtherNet/IP off.
- **Client.** `client.WithTLS` dials TLS (port 2221 when the address has
  none). A scanner on that client sends its Forward_Open over TLS and
  exchanges the connection's I/O on its own UDP endpoint in clear.
  `client.Discover` and `client.ListIdentity` (UDP) are plain and are not
  affected by `WithTLS`.
- **Random source.** Both `WithTLS` refuse a `tls.Config` with a `Rand`
  (`ErrInvalidOption`), and a server configuration from
  `GetConfigForClient` with a `Rand` fails its handshake: crypto/tls reads
  `Rand` after the handshake on the library's goroutines, where no bound
  applies. crypto/tls then uses crypto/rand.

ODVA's public list of mandatory changes (PUB00317 R23 rev3, Volume 8
edition 1.20; [docs/STANDARDS.md](docs/STANDARDS.md#cip-security))
deprecates exactly this: a Forward_Open sent over TLS on
2221 that opens a non-secure Class 0/1 connection on UDP 2222, which new
CIP Security devices may no longer offer. The library still accepts and
sends it unless the application refuses it, as below.

#### Secure-only operation

On a server:

1. Run one server, with `server.WithTLS`, and no server without it. Give
   `UseListeners` no UDP socket.
2. Set `MinVersion: tls.VersionTLS12`; for mutual authentication
   `ClientAuth: tls.RequireAndVerifyClientCert` with `ClientCAs`, and admit
   by the verified certificate in `server.WithAuthorizer` (`Peer.Verified`,
   `Peer.TLS`).
3. Refuse every Forward_Open of a Class 0/1 connection with
   `server.WithAuthorizer` (`op.Kind == server.OpForwardOpen &&
   op.Open.Class != 3`): its I/O would be in clear. The I/O endpoint stays
   open (`Listen` always opens one and `UseListeners` needs one); with
   every I/O Forward_Open refused it carries no connection and drops every
   datagram as an unknown connection (reported to `IOMetrics.OnIODropped`
   off the receiving goroutine, coalesced, and counted as
   `UnknownConnection` by `implicit.Endpoint.Stats` of an endpoint given
   to `UseListeners`). To keep it off the network as well,
   bind it to a loopback address with `server.WithIOAddress`.

On a client: `client.WithTLS` with `RootCAs` (and `Certificates` for
mutual authentication); `client.WithAllowedConnections(cip.MessageRouterPath())`
so that no I/O Forward_Open is sent, the Class 3 connection of
`Client.OpenConnection` only; no `client.Discover` or `client.ListIdentity`.

This is secure-only with respect to what the library sends and accepts. It
is not the CIP Security profile: the device has none of the CIP Security
objects, cannot be configured by a CIP Security tool, and accepts the TLS
versions and cipher suites its `tls.Config` allows. The same change list
(Volume 8 edition 1.21) permits only TLS 1.2 and DTLS 1.2 for EtherNet/IP
over TLS and DTLS; `crypto/tls` negotiates TLS 1.3 unless `MaxVersion` is
`tls.VersionTLS12`.

#### Mixed operation

TLS and plain EtherNet/IP side by side are two `server.Server` values: one
created with `server.WithTLS` (on 2221), one without (on 44818).

- They share nothing unless the application shares it: each has its own
  object model (assemblies, user objects, the symbol handler), Connection
  Manager, sessions, limits, decisions (`WithAuthorizer`) and security
  events. `Peer.TLS` is set on the TLS server's peers only.
- Both default to the I/O endpoint on UDP 2222 of the host, so the second
  `Listen` fails ("address already in use"). Open one `implicit.Endpoint`
  (`implicit.Listen`) and give it to both with `UseListeners` (the servers
  do not close it), or give them different `WithIOAddress`.
- Output ownership is per server: an exclusive owner of an output assembly
  on one server does not exclude an owner of the assembly with the same
  instance number on the other, because they are two assemblies. When
  both should reach the same process data, the application decides which
  server may own it (for example by refusing I/O Forward_Opens on one).
- The plain server is reachable by anyone who can reach 44818: TLS on 2221
  protects only the originators that use it, and adds nothing against one
  that uses the plain port.

Plain discovery next to a TLS-only server is the narrower form: a UDP
socket of the application's (for example on 44818) given to the TLS
server's `UseListeners` answers ListIdentity and ListServices in clear.

### TLS

`WithTLS` takes a standard `*tls.Config`, used as given. Set `MinVersion`
to TLS 1.2 or later; for mutual authentication set `ClientAuth:
tls.RequireAndVerifyClientCert` with `ClientCAs` on the server and
`Certificates` on the client. The library does not check a configuration
against CIP Security (versions, cipher suites, certificate profile), and
`crypto/tls` has no pre-shared keys and no cipher suites without
encryption.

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
library's ends and pins the behaviour above (`TestTLSDeploymentModes`);
`interop/tlspeers` runs the library's server against OpenSSL's TLS
client, its client against OpenSSL's TLS server, and has Wireshark's
dissector decrypt and decode a session on 2221 as EtherNet/IP
([INTEROPERABILITY.md](INTEROPERABILITY.md)). No EtherNet/IP stack or
device that implements CIP Security is among the references.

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
the TCP connection the operation arrived on, as the request handlers do:
while it runs, that connection's next packets wait and the others go on. A
UDP discovery request is decided on a goroutine of its own, at most 32 at a
time (`server.LimitDiscoveryDecisions`) and at most 4 for one sender, its
IPv4 address or the /64 of its IPv6 address
(`server.LimitDiscoveryDecisionsPerSender`): a request beyond either is not
answered, and is counted (`Server.DiscoveryRefusals`) and logged off the UDP
socket; other UDP requests go on, and `Server.Close` waits for a decision
in progress only within its bound, then counts it (`Abandoned`). UDP source addresses can be forged: the sender's
share keeps a sender whose decisions stall, and that does not forge its
address, from taking the places of the others; a peer that forges many
addresses can still take all 32, which is what the global bound caps. Its context is canceled when the server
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
cannot change what the server does. It runs on a goroutine of the server
(the connection's, or the server's lane of connection-end events, at
most 64 waiting, those beyond dropped and counted in `DroppedEvents`; a
metrics hook that blocks does not hold it) or on
the caller of `Disconnect` and `CloseConnection`; `Close` waits for a
call in progress within its bound and counts it past it (`Abandoned`).
Unset, the events cost nothing (allocation tests pin it). See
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
  `WithMaxConnections` (128); one source (an IPv4 address or an IPv6 /64)
  has a share of each pool, strictly below its total: of the sessions
  `WithMaxSessionsPerSource` (an eighth, 8), of the TCP connections,
  registered or not, an eighth of them and at least one more than its
  sessions (18), counted from accept, before the TLS handshake, the
  Authorizer and RegisterSession, of the CIP connections
  `WithMaxConnectionsPerOriginator` (an eighth, 16); the connections whose
  remote address has no IP address (an application's listener) share one
  share; peers behind one NAT address, and hosts of one IPv6 /64
  (all link-local ones among them), share theirs; a connection whose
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
- `l5x.Parse` counts everything it keeps against `l5x.Limits` and refuses a
  document type declaration, so no entity expands; an array takes memory
  for the elements in the file, not for its stated dimensions;
- `logixsim.New` takes the memory that the file states for its tags, and
  leaves out a tag above 16 MiB and what goes above 64 MiB together;
- `logixsnapshot.Parse` reads at most 32 MiB, counts tags, types, members and
  values, takes memory for the elements in the file and not for its stated
  dimensions, and accepts nothing that it would write in another way;
- replies are written with a deadline, so a peer that stops reading loses
  its session instead of blocking the server;
- I/O datagrams from other addresses, of the wrong size, with old
  sequence numbers or unknown connection IDs are dropped (and counted).

#### Limits at a glance

The main bounds on untrusted input, with their defaults and where they are set. A
fixed bound is a constant of the library.

| Input | Bound | Set by |
|---|---|---|
| Encapsulation packet (server) | 4096 octets | `server.WithMaxPacket` |
| Encapsulation data, any packet | 65535 octets (its 16-bit length) | fixed (`encap.MaxData`) |
| Common packet format items | 64 | fixed (`encap.MaxItems`) |
| EPATH segments of one path | 256 | fixed (cip) |
| Attributes of one Get_Attribute_List | 256 | fixed (server) |
| Services of one Multiple Service Packet | 1000 | fixed (server) |
| Sessions | 64 | `server.WithMaxSessions` |
| Sessions per source | an eighth of the sessions (8) | `server.WithMaxSessionsPerSource` |
| CIP connections | 128 (at most 65535) | `server.WithMaxConnections` |
| CIP connections per source | an eighth of the CIP connections (16) | `server.WithMaxConnectionsPerOriginator` |
| TCP connections, before a session | 2 × sessions + 16 | follows `WithMaxSessions` |
| TCP connections per source, before a session | an eighth of the TCP connections, at least the sessions per source + 1 (18) | follows `WithMaxSessions` and `WithMaxSessionsPerSource` |
| Idle TCP connection | 120 s | `server.WithInactivityTimeout` |
| TLS handshake; writing one reply | 10 s each | fixed (server) |
| Requested packet interval | 1 ms to 1 h | `server.WithRPIRange` |
| UDP discovery decisions in progress | 32, of which 4 per sender | fixed (server) |
| Delayed UDP ListIdentity replies | 256 | fixed (server) |
| Security events waiting, per lane | 64 (then counted, `DroppedEvents`) | fixed (server) |
| Log entries waiting | 256 (then counted, `DroppedLogEntries`) | fixed |
| Multicast joins in progress on an application `Conn` | 16 | fixed (implicit) |
| Logix read or write data (client) | 16 MiB | fixed (logix) |
| Logix fragments of one read (client) | 65536 | fixed (logix) |
| Logix template definition (client) | 1 MiB | fixed (logix) |
| Logix tag list (client) | 65536 replies, 16 MiB | `logix.WithMaxTagListReplies`, `logix.WithMaxTagListData` |
| Replies of one Logix template (client) | 65536 | `logix.WithMaxTemplateReplies` |
| EDS file | 16 MiB, 16384 sections, 262144 entries, 4096 fields per entry, 1048576 fields | fixed (eds) |
| L5X file | 128 MiB, depth 64, 256 attributes per element, 16384 types, 16384 programs, instructions and modules, 262144 members, 262144 tags, 1048576 values, 64 MiB of text, names of 512 octets, types nested 32 deep, 16 aliases in a chain | `l5x.WithLimits` (attributes: fixed) |
| Snapshot of Logix tags | 32 MiB, 4096 tags, 4096 types, 65536 members, 262144 values, types nested 32 deep | fixed (logixsnapshot) |
| Simulated controller | 16 MiB per tag and per data type, 64 MiB for all tags, 65535 elements in a dimension, 3584 user-defined types | fixed |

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
