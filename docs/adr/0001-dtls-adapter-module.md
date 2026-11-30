# ADR 0001: DTLS for CIP Security I/O: github.com/pion/dtls/v4 in an isolated adapter module

- **Status:** Proposed. The maintainer accepted the dependency **in
  principle** on 2026-11-30, subject to this record and its review. The
  implementation is **blocked** until ODVA Volume 8 (CIP Security) is
  available to the project; nothing in this record is implemented.
- **Date:** 2026-12-01
- **Deciders:** the maintainer
- **Supersedes:** nothing. **Amends:** AGENTS.md hard rule 4 ("no
  dependencies outside the standard library") once an implementation
  lands: the rule then applies to the root module, not to the adapter
  module.

## Context

go-ethernetip has EtherNet/IP over TLS on TCP 2221 for explicit messaging
(`client.WithTLS`, `server.WithTLS`, with `crypto/tls`). It does not
support CIP Security ([SECURITY.md](../../SECURITY.md)). Class 0/1 I/O runs
on UDP 2222 in the clear, also behind a TLS server.

What is public about CIP Security and DTLS:

- IANA registers 2221/udp `ethernet-ip-s` as "EtherNet/IP over DTLS"
  (ODVA, 2015-05-28); Wireshark dissects DTLS on UDP 2221 as EtherNet/IP
  ([docs/STANDARDS.md](../STANDARDS.md#cip-security)).
- ODVA's public *Specification Mandatory Change List* (PUB00317 R23 rev3,
  updated 2 April 2026) names these Volume 8 requirements, among others:
  - edition 1.21: EtherNet/IP over TLS and DTLS use TLS 1.2 and DTLS 1.2
    only;
  - edition 1.20 (effective May 2027): a Forward_Open over TLS on 2221
    that opens a non-secure Class 0/1 connection on UDP 2222 is
    deprecated, and new devices may not offer it, so a CIP Security
    device's I/O goes over DTLS;
  - edition 1.18: three non-PFS pre-shared-key cipher suites required for
    the resource-constrained profile (Table 3-5.5); Encrypt-then-MAC
    (RFC 7366) required with any AES-CBC suite; the Supported Elliptic
    Curves extension sent with any elliptic-curve suite; an I/O
    authorization policy that lets Forward_Open and Forward_Close be done
    over a DTLS session;
  - edition 1.13: GCM suites required, RSA suites optional; PSK suites not
    allowed in the factory-default state; DTLS timeouts can no longer be
    disabled;
  - edition 1.10: DTLS for all CIP communication of a UDP-only device, and
    a StartDTLS command;
  - edition 1.4: an item count in the CPF item of unconnected messages
    over UDP for DTLS; how a null Forward_Open is sent with CIP Security.
- Not public: the cipher-suite tables (3-5.4, 3-5.5), how a Forward_Open
  selects DTLS and binds an I/O connection to a DTLS session, how I/O
  datagrams are framed in DTLS records, which identities authenticate,
  the DTLS timeout attribute's semantics, and the objects 0x5D to 0x5F
  that configure all of it. They are in Volume 8, which the project does
  not have. The maintainer's decision: never infer them from captures.

The Go standard library has no DTLS. Writing a DTLS 1.2 stack (handshake
state machine with retransmission, cookie exchange, fragmentation and
reassembly, record protection, replay window) is a larger security
surface than the rest of the library's TLS use and would invent nothing
the protocol needs. The maintainer approved an exception to the
standard-library-only rule in principle for `github.com/pion/dtls/v4`,
preferably as an isolated adapter module, restricted to the DTLS
versions, cipher suites and authentication modes of the CIP Security
profile.

## Decision

1. **Library.** DTLS comes from `github.com/pion/dtls/v4`, pinned to an
   exact release (v4.0.2 at the time of writing, 2026-11-12) and moved
   only through reviewed pull requests.
2. **Isolation.** It lives in a separate Go module,
   `github.com/otfabric/go-ethernetip/dtls` (directory `dtls/`, its own
   `go.mod`, tags `dtls/vX.Y.Z`). The root module keeps no dependency
   outside the standard library: an application that does not import the
   adapter does not download, build or link pion. The root module gains
   only what the adapter plugs into (a datagram transport interface for
   the I/O endpoint and a hook by which the Connection Manager binds an
   I/O connection to a protected session), designed when Volume 8 says
   what the binding is. The adapter's `go.mod` replaces the root module
   with `../` for development (allowed for nested modules by GO-002) and
   requires a released root version for its own releases.
3. **Profile restriction.** The adapter never exposes pion's
   configuration. It builds it from a CIP Security profile value and
   allows only:
   - DTLS 1.2 (`WithMinVersion` and `WithMaxVersion` both 1.2; pion
     prefers DTLS 1.3 by default);
   - the cipher suites Volume 8's Tables 3-5.4 and 3-5.5 list for the
     profile the application selects, and only those pion implements
     without change. Where Volume 8 requires a suite pion lacks (pion
     v4.0.2 has no Encrypt-then-MAC, which Volume 8 requires for AES-CBC
     suites, and no NULL-encryption suites), the adapter leaves the suite
     out and documents the gap; it never adds a cipher suite of its own
     (`WithCustomCipherSuites` is not used);
   - the authentication modes the profile defines (certificates per
     Volume 8's certificate profile, pre-shared keys where the profile
     has them), with peer verification always on: no
     `WithInsecureSkipVerify`, no `WithInsecureHashes`, no
     `WithInsecureSkipVerifyHello`;
   - none of pion's other features: no DTLS 1.3, connection IDs, path
     migration, session tickets, 0-RTT early data, ECH, SRTP or ALPN,
     unless Volume 8 requires one.
   An application cannot widen this; it can narrow it.
4. **Handshake.** The server side keeps pion's stateless cookie exchange
   (HelloVerifyRequest) on, so an unverified source address costs one
   datagram and no state. Handshake retransmission follows RFC 6347 with
   pion's backoff; the adapter bounds the whole handshake by a deadline
   (the DTLS timeout attribute of Volume 8 once known; Volume 8 edition
   1.13 forbids disabling it). A failed handshake is a typed security
   event like `EventHandshakeFailed` on TLS, never a fallback to clear
   I/O. Admission before any state is allocated goes through pion's
   `WithOnConnectionAttempt` and the library's `server.WithAuthorizer`
   (`OpConnection`-like decision for a DTLS peer).
5. **Replay.** DTLS record sequence numbers are checked by pion's sliding
   window (default 64 records, `WithReplayProtectionWindow`); the
   encapsulation and CIP sequence checks of the I/O path stay as they are
   (`implicit`: "old encapsulation sequence", duplicates). Both layers
   apply; a datagram replayed inside the DTLS window is dropped by DTLS,
   one outside it by the CIP sequence check. The window size is a
   profile setting, not an application option, until Volume 8 says
   otherwise.
6. **Resource bounds.** Each bound is explicit, with a typed fact when it
   is reached, as the server's other limits are
   ([LIMITATIONS.md](../LIMITATIONS.md)): the number of DTLS sessions
   (shared with or derived from `WithMaxConnections`), concurrent
   handshakes (pion's listener backlog, 128 by default, set explicitly),
   the reassembly buffer of handshake fragments (pion bounds it at
   2,000,000 octets per connection; the adapter's profile caps
   certificate chains well below it), the MTU (`WithMTU`, sized to the
   I/O datagram so that I/O records are never fragmented), and the
   per-session memory measured below. A session ends with its I/O
   connection, its watchdog timeout or `Server.CloseConnection`.
7. **Interop and conformance.** No conformance claim. The adapter is
   tested against an independent DTLS 1.2 implementation (OpenSSL
   `s_client`/`s_server -dtls1_2`, as `interop/tlspeers` does for TLS) and
   Wireshark's DTLS dissector on UDP 2221, and against a CIP Security
   device or stack when one is available to the project; until then
   FEATURE-STATUS says "Implemented", not "Interop verified".

### How the cyclic I/O overhead will be measured

Before the adapter is released, and in its pull request:

- **Per datagram, without the socket:** `BenchmarkConsume` in `implicit`
  (decode, sequence checks, callback) gains a DTLS twin that opens the
  record first, and a produce-side twin that seals it; ns/op, B/op and
  allocs/op on the same machine, for each allowed cipher suite. The
  cleartext receive path is pinned at 1 allocation per Class 1 datagram
  today; the DTLS path gets its own allocation budget test.
- **On the wire:** octets per I/O datagram with and without DTLS for each
  suite (13-octet DTLS 1.2 record header plus the suite's explicit nonce
  or IV, MAC or tag, and padding), recorded from captures that Wireshark
  decodes.
- **End to end:** an e2e benchmark of N Class 1 connections (1, 16, 64)
  at the server's minimum RPI over loopback: CPU per connection, achieved
  versus requested packet interval, jitter (99th percentile of the
  inter-arrival time), and watchdog timeouts, with and without DTLS.
- **Handshake:** time and CPU per handshake for each authentication mode,
  and the time from Forward_Open to the first I/O datagram, since a
  connection must be producing within its timeout.
- **Memory:** heap per established DTLS session and per pending
  handshake, so the bounds above can be stated in octets.

The results go into the adapter's TESTING.md and the release notes, with
the hardware, Go version and pion version they were measured with.

## Dependency review (at 2026-12-01)

| Question | Finding |
|---|---|
| Licence | `github.com/pion/dtls/v4` MIT (284 files `SPDX-License-Identifier: MIT`; four example certificates CC0-1.0, not linked). Linked dependencies: `github.com/pion/logging` v0.2.4 (MIT), `github.com/pion/transport/v5` v5.1.5 (MIT; packages `replaydetector`, `deadline`, `netctx`), `golang.org/x/crypto` (BSD-3-Clause; `cryptobyte`, `chacha20poly1305`). All compatible with this module's MIT licence; THIRD_PARTY_NOTICES gains them with the adapter. |
| Size | 50 non-standard packages linked by a program that opens a DTLS listener; 35,199 lines in pion's non-test Go files of those packages. |
| Module graph | v4.0.2's `go.mod` requires pion/logging, pion/transport/v5, testify, x/crypto v0.48.0, x/sys, x/term; the full graph adds x/net, x/text, x/time, `github.com/wlynxg/anet`, go-spew, go-difflib, yaml (test or unused by the linked packages). Go 1.24 minimum. |
| Maintenance | github.com/pion/dtls: active, not archived; 76 contributors; more than 100 commits since June 2026; releases v4.0.0 (2026-11-06), v4.0.1 (2026-11-06), v4.0.2 (2026-11-12) and, on the v3 line, v3.1.16 (2026-11-17). Part of the Pion WebRTC project, which uses it in production. Security reports through the Pion organisation's SECURITY.md. **Risk:** v4 is four weeks old; v3 is maintained in parallel. |
| Known vulnerabilities | None recorded for `pion/dtls/v4`, `pion/transport/v5` or `pion/logging` (OSV and the Go vulnerability database, 2026-12-01). Earlier lines had: GO-2020-0038 (authentication), GO-2022-0460/0461/0462 (infinite loop, unbounded fragment buffer, client certificate without CertificateVerify), GO-2023-1534/1535 (panics on hello messages), GO-2026-4479 (random GCM nonces), GO-2026-6165 (panic on ECDHE_PSK ServerKeyExchange, v3 < 3.1.4), GHSA-7c2r-jhm9-43vf (signature-scheme confusion allowing impersonation, v2 and v3 < 3.1.13, published 2026-11-30). Each is fixed in or before the v4 line. govulncheck on a program linking v4.0.2: no reachable vulnerability; 17 module-level advisories in `golang.org/x/crypto` v0.48.0 (ssh and others, not linked), fixed in v0.52.0. |
| Vulnerability tracking | The adapter module's CI runs `govulncheck` on every pull request and before every release (the release gate); its `go.mod` requires `golang.org/x/crypto` at a version without known advisories; pion releases are reviewed when they appear (the repository has no automated dependency updates today); a pion security release is taken as a patch release of the adapter with a SECURITY.md entry (otfabric/engineering `standards/security.md`). SAST (`make sast`) covers the adapter's own code. |
| Fit | DTLS 1.2 client and server, cookie exchange, fragment reassembly, replay window, PSK and certificate authentication, `crypto/tls`-style certificates and verification callbacks, options to restrict versions and suites. Gaps against public Volume 8 requirements: no Encrypt-then-MAC (RFC 7366), no NULL-encryption suites; the cipher-suite tables themselves are not public. |

## Consequences

- The root module stays standard-library-only; AGENTS.md hard rule 4 is
  amended to say so when the adapter lands. Applications opt in by
  importing `github.com/otfabric/go-ethernetip/dtls`.
- The adapter has its own release line, CI, govulncheck and gorelease
  gate; the root module's API grows only by the transport and binding
  hooks, as a minor release.
- What CIP Security I/O the library can offer is bounded by pion: a suite
  Volume 8 requires and pion lacks is a documented gap, not something
  this project implements.
- Nothing changes until Volume 8 is available. Until then SECURITY.md and
  LIMITATIONS.md keep saying that I/O runs in clear and that CIP Security
  is not supported.

## Alternatives

- **Our own DTLS 1.2 implementation** on `crypto/*` primitives: no
  dependency, but the largest security surface and the one most likely
  to repeat the advisories listed above; rejected.
- **`github.com/pion/dtls/v3`** (v3.1.16): older and more widely deployed,
  maintained in parallel. Rejected for now because the maintainer
  approved v4 and v4 is the line new fixes land in first; revisit if v4
  proves unstable before the implementation starts (the profile
  restriction keeps the adapter's API independent of the line).
- **DTLS inside the root module:** simpler wiring, but every user would
  pull pion and `golang.org/x/crypto`; rejected by the maintainer's
  preference for isolation.
- **A cgo binding to OpenSSL or wolfSSL:** breaks the no-cgo property and
  cross-compilation; rejected.
- **No DTLS:** keep I/O in clear behind TLS. That is today's state and
  the fallback if Volume 8 is not obtained; it cannot meet Volume 8
  edition 1.20.
