# Roadmap: engineering workflows for Rockwell Logix

Proposed on 2026-12-30. The maintainer accepted M1 as closed and approved
ADR 0002 with amendments the same day. M2, M3 and M4 were closed on 2026-12-31,
M5 on 2027-01-01. The
[decisions](#decisions-for-the-maintainer) are answered below.
The baseline behind it is
[GAP-ANALYSIS.md](GAP-ANALYSIS.md); the first design is
[ADR 0002](adr/0002-l5x-project-model.md).

## Goal

What a developer does today with a ControlLogix or CompactLogix on the
desk, without one: take an L5X export of a project, look at it, generate
Go code for its tags, start a simulated controller from it, and test a
program against that in CI, with independent Logix clients beside it.
No Studio 5000 and no controller are needed for any of it.

It is not a Logix runtime, not a programming tool and not Studio 5000.
The generic CIP, Class 1 I/O and EDS parts of the library stay as they
are; what is specific to Rockwell stays in its own packages.

## What M0 found

- The tag services, the tag list and the templates are there and run
  against independent implementations. That is the base, and it is
  reused.
- **Change detection is documented by Rockwell and missing here**
  (class 0xAC, 1756-PM020H pages 51 to 53). Checked bindings and safe
  writes rest on it, so it comes first.
- **An L5X file has no offsets.** Generated code therefore carries
  declarations and is compared with the controller; the layout of a
  simulated controller is a simulation and is named so.
- The harness tests little of Logix beyond scalars: no structure value,
  no program scope, no refused access. Its cases grow with M1, and two
  references can serve more than their adapters declare.
- Four Rockwell documents could not be downloaded
  ([decisions](#decisions-for-the-maintainer), point 1).

## Milestones

In order. A milestone ends with a report: what changed, the gates on the
exact commit, the independent evidence, what differs and what is left.

| | Milestone | Gaps | Result |
|---|---|---|---|
| M0 (done) | Baseline | — | [go-ethernetip#88](https://github.com/otfabric/go-ethernetip/pull/88) |
| M1 (done on 2026-12-30, see [acceptance](#acceptance-of-m1)) | Checked access to tags | L1 to L8, C3, H1 to H7 | A Go type is compared with the controller before the first value, a change is noticed before a write, several tags have one outcome each |
| M2 (done on 2026-12-31, see [acceptance](#acceptance-of-m2)) | Project from L5X, Go code | L9, L10, C1, C2 | `inspect`, `validate`, `compare` and generated Go code from a project |
| M3 (done on 2026-12-31, see [acceptance](#acceptance-of-m3)) | Simulated controller, image | L11, L12, C4 to C7, H8 | A controller from a project and a scenario; the same simulated controller read by independent clients and by generated code |
| M4 (done on 2026-12-31, see [acceptance](#acceptance-of-m4)) | Snapshots, guides | L13, C8 | Data of chosen tags saved, compared and checked against a project; three guides |
| M5 (done on 2027-01-01, see [acceptance](#acceptance-of-m5)) | Hardening and the changes before a freeze | From the list of that time | Four reviews of the library and the command with their corrections; the API and the JSON output changed where a freeze would have kept a mistake. The freeze itself, v1.0.0, is a decision of its own |
| M6 | Other families and services | P5 to P8 | Assessment only, on demand |
| Outstanding | [A physical controller](#outstanding-a-physical-controller) | — | What M1 to M5 do, compared with a Logix controller. Not done; no milestone waits for it |

### Pull requests

Each line is one pull request, small enough to review alone. The
repository is go-ethernetip unless another is named.

**M1**

1. Interop pins on the current harness (H1): v0.10.6, then v0.11.0. Class 0xAC: the client reads
   and compares it, the emulation serves it (L1).
2. Tag list: access, rules for user tags, all programs; hidden tags in
   the emulation (L2). Templates and lists end with the connection or a
   change (L6).
3. ethernetip-interop: contract 1.1, the richer fixture, the cases, the
   native capabilities of ab_server and cpppo after a run (H2 to H7).
   Released before point 4 pins it.
4. Go types for tags, with the refusals of the manual and the built-in
   structures by member (L3, L4, L7).
5. Several tags with one outcome each; writes whose outcome is unknown
   are not repeated (L5). Polling of chosen tags (L8).
6. ethernetipctl: several tags in one command (C3).

#### Acceptance of M1

M1 was closed on 2026-12-30 with all of this, for the code that is released
and not for the release before it:

- Independent clients against this library's server, and this library's
  client against independent servers, with the `logix-engineering` fixture
  of ethernetip-interop v0.11.0: members of nested structures, structures as
  a whole, program tags, a refused write. The interop suite of this
  repository runs both with the code of the commit.
- The whole matrix of the harness with a build of the candidate.
- The generic CIP and Class 1 I/O cases unchanged.
- What a binding guarantees is written down
  ([LOGIX.md](LOGIX.md#what-a-binding-guarantees)).
- Point 6 is released, and the harness's own image is rebuilt from the
  released library and tested.

| What | Version | Commit |
|---|---|---|
| ethernetip-interop (references, fixture, cases) | v0.11.0 | d6e268e |
| go-ethernetip | v0.22.0 | 85829b6 |
| ethernetipctl | v0.14.0 | 484ae5f |
| Own image, `ghcr.io/otfabric/ethernetip-interop-otfabric` | v0.22.0, `sha256:db11f618489202d2430be11bb2c31d08c7868b8d3a1e69ed24b15616b3021d98` | 478aa1b of ethernetip-interop |

The released library against the thirteen references of harness v0.11.0, on
amd64 and arm64: 773 cases passed, 0 failed, 70 known differences, 1420 not
applicable. This library's interop suite against the own image of
that digest (linux/amd64): 76 passed, 0 failed. That run is of commit
3bb4a9b, v0.22.0 with one more guard in a test. The first run (of the
v0.22.0 tag, on an earlier build of the image) failed twice, neither time in
the library: the harness's own adapter read an element of a BOOL array as a
DWORD (fixed in ethernetip-interop#91), and a test wrote a tag that the
fixture `logix-engineering` does not have.

The archives of ethernetipctl match their checksums; the
binaries for macOS arm64 and Linux amd64, arm64 and armv7 were run, those
for macOS amd64 and Windows were not.

Deferred out of M1, open and not covered by any figure:

| | Why | Where |
|---|---|---|
| Aliases | A controller lists an alias as a tag; which tag it stands for is only in the project. No reference server has them | Points 7 and 11 |
| Arrays of more than one dimension in a Go type | `Bind` refuses them; the harness's fixtures have none | Generated code has no binding for them |
| Change detection against an independent server | No reference has a usable class 0xAC: cB-Sigma's enip, gologix and libplctag's ab_server have none, cpppo 6.1.0 answers without the number of attributes that 1756-PM020H (page 52) puts first, and `Bind` refuses that answer. Verified with recorded answers of a 1756-L63 and the emulation | When a reference has it |
| The status of a refused write on a controller | Not in 1756-PM020H: tests ask for a refusal, not for a code | A source |
| The access of a single member | A controller reports the access of a tag, not of a member: a write that only the member forbids is refused by the controller, not by `Bind` | — |
| The harness commit in the own image | The image names the library's version and commit; the harness's commit is only in the record of the workflow run | — |
| A physical controller | Not a condition of this roadmap | — |

**M2**

7. `l5x`: reader, limits, the states of a value, aliases, access (L9).
   Done with its pull request; [L5X.md](L5X.md).
8. Comparison of two projects and of a project with a controller, with the
   outcomes compatible, incompatible, indeterminate and excluded; schema
   fingerprint (L9). Done with its pull request: package `logixproject`,
   above `l5x` and `logix`; [L5X.md](L5X.md#comparison).
9. Go code from a project (L10). It binds with the defaults of `Bind`: the
   checks of the type, of changes and of the external access. Doing without
   one of them is a choice of the caller, visible in the caller's code, and
   never generated. The access in the project comes on top, and an alias
   gets no write. Done with its pull request; [L5X.md](L5X.md#go-code).
10. ethernetipctl: `project` commands, `generate go` (C1, C2). Done with
    ethernetipctl#61 and #62.

#### Acceptance of M2

M2 was closed on 2026-12-31, after its parts were released and what was
published was tested.

| What | Version | Commit |
|---|---|---|
| go-ethernetip (`l5x`, `logixproject`, `logix.BindReadOnly`) | v0.23.0 | ea24e9a |
| ethernetipctl (`project inspect`, `validate`, `compare`, `generate go`) | v0.15.0 | 7f3ce82 |
| ethernetip-interop and its own image | v0.11.0 and v0.22.0, unchanged | as for [M1](#acceptance-of-m1) |

**The library**, before its release, on the code of the release (2564b3a;
after it only documents and the terms in the manifest of the recordings
changed):

- This repository's interop suite against the images of harness v0.11.0,
  EtherNet/IP over TLS included: 333 passed, 4 skipped, 0 failed, and the
  matrix is the one committed. Against the own image of v0.22.0: 76 passed,
  19 skipped, 0 failed.
- The packages that test with recordings, under the race detector: 1340 tests
  passed, 1 skipped, which needs the source files of the excerpts. Chaos, stress and the
  builds for all platforms: no failure. All 26 fuzz targets, 30 s each: no failure.
- Additions only against v0.22.0. The module of the proxy has the files of
  the tag.

**The tool**, as published:

- The seven archives match their checksums. Each binary names commit 7f3ce82,
  an unmodified tree and go-ethernetip v0.23.0.
- Eleven commands with their exit codes, among them a comparison with the
  simulated controller of the same binary, on macOS arm64 and amd64 (Rosetta)
  and Linux amd64, arm64 and armv7 (containers, in part emulated): as
  documented. The generated Go file is the same on all of them and on Windows.
- Windows amd64 only under Wine: the commands on files, and the comparison
  with a simulated controller on macOS. Its own simulated controller does not
  start there, because Wine refuses an option of the UDP socket; v0.14.0 does
  the same. The binary for Windows arm64 was not run.
- The installer: new on macOS arm64 and Linux amd64, arm64 and armv7, and
  from v0.14.0 to v0.15.0 on Linux arm64; `go install` too. The installer for
  Windows was not run.

What M2 does not do, open and not covered by any figure:

| | Why | Where |
|---|---|---|
| A physical controller | Nothing of M2 ran against one. A comparison with a controller was tested with this library's emulation only | [A project with its recording](../testdata/captures/README.md#a-project-with-its-recording) would settle part of it |
| A comparison with a controller that is compatible as a whole | A controller does not tell constants, the access of members, or what an alias stands for. The caller answers for these by code, and it is an assumption | — |
| Which types are predefined | No source with a list that can be used. A predefined type is accepted by its name | 1756-RM014 |
| `--accept` by kind | A name is for a data type and a tag alike. The library's `Acceptance.Kind` can tell them apart, the tool cannot yet | Can be added |
| What `GenerateGo` binds, and what not, as data | It is in comments of the generated file | Can be added |
| A write through an alias | What it needs is not established, so none is generated | — |
| Layout of a data type from a project alone | An L5X file has no offsets | Point 12, as a simulation |

**M3**, started on 2026-12-31

11. Emulation: aliases, access by member, constants, several values
    together, a database replaced (L11). Also the octets of an element in
    the tag list (Symbol attribute 7), which recorded controllers give.
    In v0.24.0. Left out: the bit position of a BOOL tag and a member by
    its number, which no client has needed so far
    ([recorded gaps](GAP-ANALYSIS.md#7-what-wireshark-dissects-and-the-library-does-not)).
12. Twin: project, simulated layout, scenarios, clock (L12). Package
    `logixsim`, in v0.24.0
    ([docs/L5X.md](L5X.md#simulated-controller)). Left out for want of
    evidence: 64-bit and unsigned members, arrays of structures in a
    structure, an INT directly after BOOLs. Who may connect is for
    point 14, which names the clients.
13. Faults: refused, late, lost answer, connection lost, restart, a
    second project (L12). In v0.24.0 ([docs/L5X.md](L5X.md#faults)).
14. ethernetipctl: `adapter --project --scenario --check`, admission of
    clients, image, the suite with independent clients (C4 to C7). With a
    project only named clients are admitted unless told otherwise; without
    one the adapter stays as it is; faults are set by who runs it, never by
    a client. In ethernetipctl v0.16.0 (ethernetipctl#65).
15. ethernetip-interop: independent clients against the image (H8). In its
    CI, under `own/ethernetipctl` (ethernetip-interop#92).

M3 closes when independent clients have read and written the simulated
controller, the simulator admits named clients only, and the released
library, tool and image have been checked together.

#### Acceptance of M3

M3 was closed on 2026-12-31, after its parts were released and what was
published was tested together.

| What | Version | Commit |
|---|---|---|
| go-ethernetip (`logixsim`, the emulation in `logix`) | v0.24.0 | a99d969 |
| ethernetipctl (`adapter --project`, `--scenario`, `--check`, `--allow-client`) | v0.16.0 | 25360e4 |
| Image, `ghcr.io/otfabric/ethernetipctl:0.16.0` | `sha256:9abcd7f99040b464a22a9b88908fde3766e4b00985676b7c34d3028e2b24d024` | 25360e4 |
| — linux/amd64 | `sha256:cd4384b348874fe3a93a06cfdbcb4bc29f6b8fd4ec7f1e59aab5a949edce06ec` | |
| — linux/arm64 | `sha256:dc4fa9b7afe9ef3a8695e13c7dffba7ad896ab6ddef8330bd1ead6963e86a442` | |
| ethernetip-interop, references | v0.11.0, unchanged | d6e268e |
| ethernetip-interop, clients against the image | no release | 1995b3d |

**Independent clients.** Ten: cpppo, pycomm3, libplctag, gologix, pylogix,
etherip, eip-rs, node-ethernet-ip, go-ethernet-ip and cB-Sigma's enip. All
read tags, a member of a structure and its alias; nine write. A tag without
external access is not read, a constant and a read-only tag are not written.
With `--allow-client` each is refused at another address and served at the
one that is named.

| Run | Result |
|---|---|
| Suite of ethernetipctl, simulator of the commit, published clients: CI, native amd64 and arm64 | passed |
| The same suite against the published digests: arm64, and amd64 emulated | 50 passed, 3 skipped, 0 failed on each |
| Suite of ethernetip-interop, published simulator by digest, clients of the commit: CI, native amd64 and arm64 | 65 passed, 1 known difference, 5 not supported by a client, 0 failed on each |

The two suites overlap on purpose: one is a check of a change to the
simulator, the other of a change to a client. The three skipped are
operations that a client does not have: a tag list (cpppo, etherip) and a
write (go-ethernet-ip).

**Generated Go code** from the same project reads and writes the published
simulator, in turn with each of the ten clients; it has no write for the
constant and the read-only tag. This test is part of the required check of
ethernetipctl.

**What was published:**

- The module of v0.24.0 has the files of the tag and its sum is in the public
  checksum database. Additions only against v0.23.0.
- The seven archives of v0.16.0 match their checksums. Each binary names
  commit 25360e4, an unmodified tree and go-ethernetip v0.24.0 with the public
  sum. `--check`, `generate go` and the refusal to start without a named
  client were the same on macOS arm64 and amd64 (Rosetta) and Linux amd64,
  arm64 and armv7 (containers, in part emulated). The Windows binaries were
  not run.
- The image is pulled without an account, runs as a user without privileges,
  and has a build provenance that names the release workflow and commit
  25360e4. `latest` is the same digest.

**Known differences:**

- libplctag 2.7.3 sends a write whose answer is lost again and reports a
  success: the controller did it twice. Both suites expect exactly this of
  libplctag, and the contrary of the other clients that write. Whether it is
  meant for writes is not known; a report is drafted and not sent.
- The tag list of `adapter --logix` and of a model has the octets of an
  element since v0.16.0 (Symbol attribute 7, 0 before).

What M3 does not do, open and not covered by any figure:

| | Why | Where |
|---|---|---|
| A physical controller | Nothing of M3 was compared with one. It is a simulation: no logic runs | Not a condition of this roadmap |
| The layout of a structure | Simulated by rules that name their evidence: two examples of 1756-PM020H and templates of two recorded controllers. 64-bit and unsigned members, arrays of structures in a structure and an INT directly after BOOLs have none, and their types are left out | A recording with its project |
| Who a client is | `--allow-client` filters by IPv4 address. It is no authentication, and behind address translation, such as a published Docker port, clients cannot be told apart | — |
| IPv6 | The adapter serves IPv4 only | — |
| A second project while the tool runs | The library has it (`Controller.Load`), the tool does not | Can be added |

**M4** Started on 2026-12-31. It only reads from a controller: restoring a
snapshot is not part of it.

16. Snapshots in the library (L13): package `logixsnapshot`
    ([docs/SNAPSHOT.md](SNAPSHOT.md), [ADR 0003](adr/0003-logix-snapshots.md),
    accepted). In v0.25.0.
17. ethernetipctl: `snapshot take`, `inspect` and `compare`, and `tag watch`
    (C8). In ethernetipctl v0.17.0 (ethernetipctl#66, #67).
18. Guides: test without a controller; Go code from L5X; compare a running
    controller with a project. In
    [ethernetipctl](https://github.com/otfabric/ethernetipctl/blob/v0.17.0/docs/guides/README.md),
    whose suite runs their commands.

#### Acceptance of M4

M4 was closed on 2026-12-31, after its parts were released and what was
published was tested together.

| What | Version | Commit |
|---|---|---|
| go-ethernetip (`logixsnapshot`) | v0.25.0 | eb1f723 |
| ethernetipctl (`snapshot`, `tag watch`, guides) | v0.17.0 | ab6c010 |
| Image, `ghcr.io/otfabric/ethernetipctl:0.17.0` | `sha256:b552de83dd6930f4dfe682cb3a1b95089634c79fa5766aeb156dbf9c185d7843` | ab6c010 |
| — linux/amd64 | `sha256:3b36ca3ae09da6e5d4ba8ed7c03b92e4b183d26446482970e107a62c0247a7f7` | |
| — linux/arm64 | `sha256:98f47310a3cf0beb9884ae613a0aeeffd561d2667bdd3203ab62a07654631884` | |
| ethernetip-interop | v0.11.0, unchanged | d6e268e |

| Asked for | What there is |
|---|---|
| Format | Version 1, typed, every value with its bits, one form for one content; identity of the controller, fingerprint of the project where one is given, types and times. Files of version 1 are fixtures that are not edited: from v0.25.0 on the format is a contract |
| Consistency | A change of the tags that the controller tells, or a lost connection, leaves no snapshot. Every tag has the times it was read between; nothing says that a snapshot is of one instant |
| Comparison | Equal, changed, incompatible, missing, added, unreadable and indeterminate apart. Types and values are answered each by itself; the device and the fingerprint are shown and decide nothing |
| Watch | Up to 100 named tags, at 100 ms or more, one outcome for each tag and round. It ends with a signal, `--count` or `--duration`; no round begins after `--duration`, and a controller that stops to answer is an error |
| Safety | Reads only. There is no restore |
| Files | Read within limits, written whole or not at all, an existing one kept without `--force` |

| Run | Result |
|---|---|
| Suite of ethernetipctl at the released code: CI, native amd64 and arm64 | passed |
| The same suite against the published digests: arm64, and amd64 emulated | 56 passed, 3 skipped, 0 failed on each |

The suite takes a snapshot of the published simulator (v0.16.0, by digest),
has an independent client write to it, and looks at what the comparison and
the watch then say. The three skipped are operations that a client does not
have, as for M3.

**What was published:**

- The module of v0.25.0 has the files of the tag and its sum is in the public
  checksum database. Additions only against v0.24.0.
- The seven archives of v0.17.0 match their checksums. Each binary names
  commit ab6c010, an unmodified tree and go-ethernetip v0.25.0 with the public
  sum. The new commands were run on macOS arm64 and amd64 (Rosetta) and Linux
  amd64, arm64 and armv7 (containers, in part emulated). The Windows binaries
  were not run.
- The image is pulled without an account and has a build provenance that
  names the release workflow and commit ab6c010. `latest` is the same digest;
  the digest of 0.16.0 is unchanged.

**Known differences:** none new. That of libplctag with a lost answer
([M3](#acceptance-of-m3)) stays; its report was sent later ([M5](#acceptance-of-m5)).

What M4 does not do, open and not covered by any figure:

| | Why | Where |
|---|---|---|
| A physical controller | Nothing of M4 was compared with one | [Outstanding](#outstanding-a-physical-controller) |
| A snapshot of one instant | Many tags take more than one request, and nothing establishes that a controller answers even one request from one instant | — |
| A change on a controller without class 0xAC, or one undone between two looks | The controller does not tell it. Where the class is missing, the snapshot and the watch say so | [LIMITATIONS.md](LIMITATIONS.md) |
| A value that changes and changes back between two rounds | The watch polls | — |
| Restore | Needs a record and a decision of its own | Below |

**M5** Four independent reviews of the library and the command read the
code against the protocol, the documents and what the tests do not reach, and
showed each finding with a run or a line. None was of the first order. What
came of it, and what is left to decide before the API is frozen, is in
[The hardening round](#the-hardening-round). The Class 3 Forward_Open to the
Message Router with a connection point, which a recorded Logix controller
accepts, is accepted for the point 1. The external access of a tag has no
recording; what would settle it is
[a project with its recording](../testdata/captures/README.md#a-project-with-its-recording).

#### Acceptance of M5

M5 was closed on 2027-01-01, after its parts were released and what was
published was tested.

| What | Version | Commit |
|---|---|---|
| go-ethernetip: corrections of the reviews | v0.26.0 | 9a8aac2 |
| ethernetipctl: the same | v0.18.0 | 608d8b7 |
| go-ethernetip: the API changes of ADR 0004 | v0.27.0 | 061de32 |
| ethernetipctl: the changes of the JSON output | v0.19.0 | bf02bb6 |
| Image, `ghcr.io/otfabric/ethernetipctl:0.19.0` | `sha256:c98676b987d4526d1a4b66618464e9373ab1db491d9b8d141e31f29d71cfb375` | bf02bb6 |
| — linux/amd64 | `sha256:74a604f11e68e600909dd1f02024bd276f9736c60e373c7983f99303f7a794fa` | |
| — linux/arm64 | `sha256:5598b409250b744891e25b99357e70a05642ba0549a7702c4eb17b76cf39ccc3` | |
| ethernetip-interop | v0.11.0, unchanged | d6e268e |

| Asked for | What there is |
|---|---|
| Corrections before features | 62 findings, each corrected with a test or written down ([below](#the-hardening-round)) |
| Numbers | One that readers disagree about is refused before a connection; nothing is reinterpreted |
| Changes of a device | Need a choice of route on the command line; the environment does not make it |
| Contracts | The breaks that a freeze would have made permanent, in one release each, with what to write instead ([upgrading.md](upgrading.md#v0270), release notes of ethernetipctl) |
| Snapshots | Version 1 of the format is unchanged |

| Run | Result |
|---|---|
| Independent implementations with the code of v0.27.0, native amd64 and arm64 | passed |
| CI of ethernetipctl at the released code, its suite on native amd64 and arm64 | passed |
| The same suite against the published digests of 0.19.0: arm64, and amd64 emulated | 56 passed, 3 skipped, 0 failed on each |

**What was published:**

- The module of v0.27.0 has the files of the tag and its sum is in the public
  checksum database.
- The seven archives of v0.19.0 match their checksums. Each binary names
  commit bf02bb6, an unmodified tree and go-ethernetip v0.27.0 with the public
  sum. The one for macOS arm64 passed the end-to-end tests; the others were not
  run.
- The image is pulled without an account and has a build provenance that names
  the release workflow and commit bf02bb6. `latest` is the same digest; the
  digest of 0.18.0 is unchanged.

**Known differences:** none new. That of libplctag with a lost answer
([M3](#acceptance-of-m3)) is reported as
[libplctag/libplctag#705](https://github.com/libplctag/libplctag/issues/705).

What M5 leaves open:

| | Why | Where |
|---|---|---|
| A physical controller | Nothing was compared with one | [Outstanding](#outstanding-a-physical-controller) |
| Build provenance of the binary archives | They have checksums only; it belongs in the release workflow that the organisation shares | LIMITATIONS.md of ethernetipctl |
| The Nightly of ethernetipctl | It ran into the time limit of `go test` on 2027-01-01. The limit is corrected, and a run started by hand passed; a scheduled one is still to pass | [ethernetipctl#69](https://github.com/otfabric/ethernetipctl/issues/69) |
| The own image of the harness | Has go-ethernetip v0.22.0 | [otfabric/ethernetip-interop](https://github.com/otfabric/ethernetip-interop) |
| v1.0.0 | After a hardening round of the whole stack, and a decision of the maintainer | [ADR 0004](adr/0004-api-and-cli-freeze.md) |

#### Outstanding: a physical controller

Open. Nothing of M1 to M5 was compared with a physical Logix controller: the
evidence is official documents, recordings of real controllers, independent
implementations and simulation. What it would settle:

- the layouts that are computed or simulated, and the types that are left
  out for want of evidence;
- the external access of a tag and of a member, and the status of a refused
  write;
- the change of class 0xAC during a download and an online edit;
- snapshot, watch and comparison with a project on a running controller.

It needs a controller that is not in production and its owner's consent; [a
project with its recording](../testdata/captures/README.md#a-project-with-its-recording)
would settle a part of it. Until then no document says that a controller was
tested.

A restore of data is not in this list. It needs a record of its own and
an explicit decision.

#### The hardening round

Four reviewers who had not written the code read it: the client, the codecs
and EDS; the server, the I/O endpoint and the scanner; the Logix packages;
the command. They were asked for what a user would suffer from, with a run
that shows it. There were 62 findings, 20 of them of the command, and none of
the first order (data written to the wrong place without a sign, a crash from
the network, a stop of everything). Each is corrected with a test, or stands
in [LIMITATIONS.md](LIMITATIONS.md), in the documentation of the function, or
below.

| Area | What was wrong, in short |
|---|---|
| Session of a client | A session that the target no longer knew (0x64) was used for ever. A caller that gave up ended the attempt of the others. A Class 3 connection could be used on the session after its own |
| End of a connection | One blocked callback kept other connections producing, or cost them their Forward_Close. A process that stood still timed out connections whose data had arrived. A shutdown could last longer than its bound |
| Server under pressure | It ended when the process was out of descriptors for a moment. Class 0 multicast data had a sequence count |
| Bindings | A session with the handle of the last one was taken for it. `WithoutAccessCheck` did not ask for the access |
| Files | `010` was eight in EDS files, paths and routes. In a file it is ten, with a warning of `Validate`; in a path or a route it is refused, so that no request goes elsewhere than before. The RPI of a connection was not in the EDS file that was made of it |
| Tests | Six more fuzz targets, for the decoders that had none |

What the reviews asked and no source answers is not guessed: braces within
the strings of an EDS data set; a member of an odd size at the end of an EDS
assembly; status 0x64 with the handle 0; a change-of-state connection without
an inhibit time; a T->O connection ID of 0; whether a Logix controller gives
a session handle again.

What had to be decided before the API is frozen, with the decision of
[ADR 0004](adr/0004-api-and-cli-freeze.md), which also has those of the command.
The changes are in v0.27.0 ([upgrading.md](upgrading.md#v0270)).

| | Until v0.26.0 | Decision |
|---|---|---|
| Output on connection loss | `Assembly.OnWrite` is not called; `Run` and `OnConnectionClosed` tell | Stays. An addition is possible later |
| `implicit.EndpointOption`, `logix.ClientOption` | Cannot fail; a wrong value is ignored | Changed: options that can fail, and one constructor for each |
| `Close` | With a context and an error on `Scanner`, `IO` and `Conn`, without a context on others, without either on `implicit.Connection` | Changed: `Close()` and `Shutdown(ctx)`, both with an error, everywhere |
| Metrics interfaces | A method more is a break | Stay. No interface gets another method; what is new is an optional interface |
| `logix.StringTemplate`, `server.DefaultIdentity` | Variables that a program can change | Changed: functions |
| `logix.Client.Template` | Returns the template that the client keeps | Changed: a copy |
| Outcomes and access | Three outcome types and two of the external access, one for each package | Stay: they say different things |
| `client.Conn` | Has no `Done` and `Err`, as `Client` and `IO` have | Added |
| `eds.Connection.Class` | The lowest of several classes, without a sign of the others; -1 for none | Changed: `Classes`, a list; generated code leaves the choice to its caller |


### What depends on what

- Point 4 needs point 1 (a binding is only as good as the check before
  a write) and point 3 (independent targets with nested types). Done
  before point 3: by member it runs against cB-Sigma's enip; a structure
  as a whole waits for the richer fixture of point 3 (H3), because the
  one there has a STRING member.
- M2 needs nothing of M1 to read a file. Its comparison with a
  controller (point 8) and its generated code (point 9) need points 2
  and 4.
- M3 needs M2, and point 11 needs point 2.
- Releases: the harness first where a suite pins it, then the library,
  then the tool and its image. No release without the maintainer's
  word.

## Rules for all of it

- A feature needs a source: an official document, a recording, an
  export, or an independent implementation that ran. Where there is
  none, the work stops and the gap is parked
  ([GAP-ANALYSIS.md](GAP-ANALYSIS.md#parked)).
- The words stay apart: "fits the project" is not "the same build";
  "simulated" is not "a controller"; polling is not a subscription; a
  saved set of values is not a backup of a project.
- Nothing changes a controller beyond the value of a tag that the user
  named: no mode, no program, no forces, no safety data, no outputs of
  modules, no firmware.
- No dependency outside the standard library in the root module; no
  telemetry exporter; no benchmark as a deliverable.
- Tests run in isolated local simulation. No device, no scan of a
  network.

## Decisions for the maintainer

Points 1 to 6 were answered on 2026-12-30.

1. **Sources.** The copy of 1756-PM020H in a pinned module is accepted as
   the working source. Rockwell's literature site refuses automated
   downloads; still useful as files: 1756-RM014 (import/export), revision I
   of 1756-PM020, 1756-PM021 and 1756-RM094 (parameters), 1756-PM004
   (external access) and `TypeEncode_CIPRW.pdf` (structure handle). What
   rests on a part of a manual says so.
2. **ADR 0002** is approved with amendments, which are in
   [its text](adr/0002-l5x-project-model.md).
3. **Fixtures**: the three exports of Studio 5000 are committed after a
   check of licence, notices and content. The schema file with a Rockwell
   copyright notice is not copied.
4. **Order**: M1 first; M2 in four pull requests (points 7 to 10), without
   simulation and layouts, which are M3.
5. **Admission in the simulator** (C5): with a project, restrictive by
   default. `ethernetipctl adapter` as it is keeps its behaviour.
6. **Program scope**: declarations are included. A binding for a program tag
   is generated only where the access to it is established.
7. **Upstream reports** from the harness work are drafted after a real
   run and sent only with an explicit agreement. Given for the wrong
   element of enip v0.2.1: cB-Sigma/enip#11, tracked as
   ethernetip-interop#89.
