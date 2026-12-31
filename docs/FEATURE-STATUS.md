# Feature status

What go-ethernetip supports and how far each part is verified.
The detail of every feature, and the generated results per peer, are in
[INTEROPERABILITY.md](../INTEROPERABILITY.md); what is left out, and why, in
[LIMITATIONS.md](LIMITATIONS.md).

None of this is a conformance claim: go-ethernetip has not been through ODVA
conformance testing and the ODVA specifications are not available to this
project ([STANDARDS.md](STANDARDS.md)). Behaviour follows public sources and
the reference implementations.

Status words, as in INTEROPERABILITY.md:

- **Interop verified**: passed against at least one named independent
  implementation, at a digest-pinned version, in CI.
- **Tested**: also exercised end to end between the library's own ends, in CI.
- **Implemented**: in the library, with unit tests.
- **Partial**: implemented with the restriction named.
- **Not implemented**: absent.
- **Certified**: none. go-ethernetip is not conformance tested and makes no
  certification claim.

## Features

| Area | Status | Notes |
|---|---|---|
| Encapsulation: sessions, ListIdentity, ListServices, SendRRData, SendUnitData, common packet format | Interop verified | NOP, ListInterfaces, status codes and the inactivity timeout: implemented |
| EtherNet/IP over TLS (TCP 2221): TLS support | Implemented | explicit messaging only; TLS against OpenSSL in both roles and the stream decoded by Wireshark; no EtherNet/IP peer that implements it. Enabling it does not turn off 44818 or cleartext I/O on 2222 ([SECURITY.md](../SECURITY.md#tls-support-is-not-cip-security)) |
| Secure-only operation, mixed operation | Application's choice | no switch: secure-only is a TLS-only server that refuses Class 0/1 Forward_Opens and a client restricted to the Message Router path; mixed is two servers, one with TLS ([SECURITY.md](../SECURITY.md#secure-only-operation)); pinned by `TestTLSDeploymentModes` |
| CIP Security profile: DTLS (UDP 2221), CIP Security objects (0x5D, 0x5E, 0x5F), profile restrictions on versions, cipher suites and authentication | Not implemented | ODVA Volume 8 not available; no conformance claim |
| CIP data types, EPATH, Message Router, Multiple Service Packet | Interop verified | |
| Server objects: Identity, Message Router, Assembly, Connection Manager | Interop verified | |
| Server objects: Port, TCP/IP Interface, Ethernet Link, user objects | Implemented | |
| Server objects: Parameter, File, QoS, DLR, CIP Security objects | Not implemented | |
| Class 3 connected messaging | Interop verified | |
| Forward_Open size negotiation (client, Class 3, opt-in) | Implemented | e2e against scripted targets with separate O->T and T->O maxima and against the library's server; checked by hand against libplctag's ab_server 2.7.3 (`--no_large_fo`, `--reject_size`), not in the automated matrix |
| Class 1 cyclic I/O, exclusive owner, input only, listen only, T->O multicast | Interop verified | |
| Class 0 I/O, run/idle, timeouts and recovery, electronic key check, Sockaddr Info | Implemented | |
| Application trigger | Partial | server, Class 3 only |
| Class 2, redundant owner, CIP Safety, scheduled priority | Not implemented | |
| Logix tags: read, write, fragmented, read-modify-write, tag list, templates | Interop verified | client and emulation; the emulation holds tags and templates only |
| Logix Go types by member (`Bind` with `ByMember`), several tags with one outcome each (`ReadTags`, `WriteTags`) | Interop verified | against cB-Sigma's enip |
| Logix Go types, whole structure (`Bind`) | Tested | the octets of the examples of 1756-PM020H (pages 48 to 50, 61, 62) and the emulation; cB-Sigma's enip with the `logix-engineering` fixture |
| Logix change detection (class 0xAC) | Tested | specification, recorded answers of a 1756-L63 and the emulation; **no live run against an independent implementation** ([evidence](LOGIX.md#changes-of-the-controller)) |
| Logix external access in the tag list (`WithExternalAccess`), and the check before a binding's write | Interop verified | read/write, read-only (cB-Sigma's enip) and a server that does not tell it (ab_server); no reference has a value of unknown meaning |
| Logix polling (`Poll`) | Tested | |
| Instance addressing (Symbol object) | Implemented | emulation only |
| Logix I/O module tag names (`Local:1:I.Data[0]`) | Implemented | sent as one symbol, as pycomm3 and libplctag do; a recorded controller lists its module tags so, no recording or interop peer reads one by name |
| Emulation access checks (`CheckRead`, `CheckWrite`) | Implemented | |
| Emulation of aliases, access by member, constants, values set together, a replaced database | Implemented | fuzzed; access of whole structures after 1756-PM020H, page 33; the octets of an element in the tag list agree with a recorded controller; the statuses for a refusal and the list entry of an alias are not from a controller |
| Per-connection multicast interface (`IOConfig.MulticastInterface`) | Tested | end-to-end on the loopback interface; one host interface per test runner |
| EDS: parser, views, validation, formatting, code generation | Implemented | fuzzed; parses cpppo 5.8.0's generated EDS (interop suite); no conformance corpus to verify it against |
| Logix projects from L5X files: types, tags, values, aliases, access (`l5x`) | Implemented | fuzzed; three exports of Studio 5000 (34, 35, 36), whose decorated values agree with their L5K form |
| Comparison of a Logix project with another one or a controller; fingerprint (`logixproject`) | Implemented | fuzzed, fixed vectors; with a controller only against the emulation, whose templates the tests write; no controller or independent target was compared |
| Go code from a Logix project (`logixproject.GenerateGo`) | Tested | the output for the fixtures is type-checked, and that for a sample project runs against the emulation; not against a controller |
| Simulated controller from a Logix project, scenarios, faults (`logixsim`) | Interop verified | tags, members, aliases, access, constants, the tag list and a lost answer, with ten independent clients in the CI of ethernetipctl and of ethernetip-interop ([M3](ROADMAP.md#acceptance-of-m3)). Tested only: a structure as a whole, the other faults, a second project. The layouts agree with two examples of 1756-PM020H and the recorded templates of a 1756-L61 and a 1756-L63; not compared with a physical controller. Fuzzed |
| Snapshots of Logix tags: collection, file format, comparison (`logixsnapshot`) | Tested | end-to-end against the emulation and the simulated controller; the file format has fixed files of version 1 and is fuzzed from both sides; no controller or independent target was read |

## Verification

| Evidence | Where |
|---|---|
| Unit, end-to-end, chaos, stress and leak suites with the race detector | [TESTING.md](../TESTING.md) |
| Coverage of at least 90 % in total and per package | `make coverage-check coverage-pkg-check` |
| Fuzz targets on the decoders, the client and the server, in CI and in `fuzz.yml` | `make fuzz` (every `Fuzz` function) |
| Independent peers: ethernetip-interop v0.11.0, images pinned by digest | `interop/harness_test.go`, `interop.yml`, nightly |
| Recorded traffic of a 1756-L63 (15.4) and a 1756-L61 (16.20) ControlLogix, a 1756-ENBT/A (4.3), a Micro850 (12.11), a MicroLogix 1400 and unidentified targets: decode, encode, client and server replay | [testdata/captures](../testdata/captures/README.md), `*/capture_test.go` |

## Platforms

Tested natively on Linux, macOS and Windows, amd64 and arm64; FreeBSD and
32-bit ARM Linux are built, not tested. The interop suite runs on Linux amd64
and arm64. Multicast needs `IP_ADD_MEMBERSHIP` (Unix, Windows). Go 1.26 and 1.27
in CI.
