# Gap analysis: Rockwell Logix engineering workflows

The baseline (M0) of the [roadmap](ROADMAP.md): what go-ethernetip,
ethernetipctl and ethernetip-interop have on 2026-12-30, what the
reference implementations have, what the sources say, and what is
missing. Nothing in this document is implemented by it.

Words used here:

- **Official**: a Rockwell Automation publication that was read for this
  document, cited with its page.
- **Recording**: traffic of a real device in
  [testdata/captures](../testdata/captures/README.md), with its evidence
  class (A to D).
- **Export**: an L5X file that Studio 5000 Logix Designer wrote, with a
  known licence.
- **Run**: an independent implementation that ran in ethernetip-interop,
  at a pinned digest.
- **Source read**: an independent implementation whose source says so. It
  did not run for this document, so it is a lead and no evidence yet.
- **None**: no source was found. Such a gap is parked.

## 1. Baseline

### Commits, releases and gates

| Repository | Commit | Release | Gates on that commit |
|---|---|---|---|
| go-ethernetip | `aabd85d523d400a211fc70b5c62b3456ddb51d61` (main) | v0.21.0 = `cb97f8116e49d930950c3f3e8312a28c87b1909c`, 2026-12-24 | `make test` here: 22 packages pass (macOS arm64, Go 1.27.5). GitHub: Release [51576067157](https://github.com/otfabric/go-ethernetip/actions/runs/51576067157) on `cb97f81`; Docs [51866051301](https://github.com/otfabric/go-ethernetip/actions/runs/51866051301), Interop [52526353605](https://github.com/otfabric/go-ethernetip/actions/runs/52526353605) (2026-12-29) and Fuzz (long) [52722133057](https://github.com/otfabric/go-ethernetip/actions/runs/52722133057) (2026-12-30) on `aabd85d`. The commit after the release changes documents only |
| ethernetipctl | `d4e08d319bbf8e4f4f9bb31baedf10d7e04039b0` (main) | v0.13.0, the same commit, 2026-12-24 | `make test` here: 12 packages pass. GitHub: CI [51578380557](https://github.com/otfabric/ethernetipctl/actions/runs/51578380557), Nightly [52734312327](https://github.com/otfabric/ethernetipctl/actions/runs/52734312327) (2026-12-30). On go-ethernetip v0.21.0 |
| ethernetip-interop | `0a85e5aa5c89d643099a4940218ffd2f96f76d35` (main) | v0.10.6, the same commit, 2026-12-24, contract 1.0 | GitHub: CI [52512895366](https://github.com/otfabric/ethernetip-interop/actions/runs/52512895366) (2026-12-29). Not run here |

The interop suite did not run on this machine for this document: the
GitHub runs above are the record.

Two things are behind:

- go-ethernetip's interop suite pins ethernetip-interop **v0.10.4**
  (`interop/harness_test.go`), and its matrix is of 2026-12-13. v0.10.6
  changed two reference images (cpppo 6.1.0, gologix 0.46.0-beta), so by
  the rule of TESTING.md the pins have to move.
- [PROGRESS.md](../PROGRESS.md) ended at v0.5.2 and harness v0.9.3. This
  pull request points it to the roadmap.

### Reference images of ethernetip-interop v0.10.6

`ghcr.io/otfabric/ethernetip-interop-<name>:v0.10.6`, digests from the
release notes.

| Name | Upstream | Roles | Digest |
|---|---|---|---|
| opener | OpENer 2.3-592 (`fb90c991`) | target | `sha256:37dc1572e788d67819857923e19e86ca6cac4c43d5ed5204f6aad0b1ac94c933` |
| eipscanner | EIPScanner 1.3.0-33 (`12c89a57`) | originator | `sha256:0dc3f297c4d25054a4d21348c4cbd20c1b750c30b1c829415e685281188b3f89` |
| cpppo | cpppo 6.1.0 (`88b20c22`) | both | `sha256:3af09320229f13f42225ae1e51e7437003a562c7bd37129f63b76e4aeaa1d44d` |
| pycomm3 | pycomm3 1.2.16 (`36aeb19b`) | originator | `sha256:79d48b15de1ef564696dca06e11df08111e8385ae2d1f10830525016b4ef8f7f` |
| libplctag | libplctag and ab_server 2.7.3 (`1db46c3f`) | both | `sha256:f94f23886dcf910311d64ed42b473dd497f268b579ac238462ef110da6dbeebe` |
| gologix | gologix 0.46.0-beta (`fc570de8`) | both | `sha256:c84424602434bb7da6e07f242c3dab97fefe4eea63dd03e71a17da2b57cfdb56` |
| pylogix | pylogix 1.1.8 (`7c0eb33d`) | originator | `sha256:decf9be2acfe48b7949f7de059885cac722bfd0d4975ce72e49bfbb03ed84d62` |
| etherip | ornl-epics/etherip 1.0-67 (`ce0688ae`) | originator | `sha256:e38a5ed022fd6ee11c16de4cbde4376d7f4dba97e4d5d69b25b7e8cbce08fefd` |
| eiprs | rseip 0.3.1-2 (`16e2236a`) | originator | `sha256:b735349d5cb572dcd2d62a640a5a06864edb9eee2c703308146446551ab52beb` |
| nodeeip | node-ethernet-ip 2.0.0 (`4743b077`) | originator | `sha256:c1df09d81840101b4c6c7ae996f79a79cb804c59f08a9a91a2b5e91a66d569b4` |
| eeip | EEIP.NET 1.6.0 (`58b91a0c`) | originator | `sha256:1bbf1d53bb709dbfb272ca314967f33a7d1b49c906e608c9070452c4dfb9c270` |
| lokieip | loki-os/go-ethernet-ip (`535f7975`) | originator | `sha256:d2e81c0f8b4a074ac08780a0563ffbd1595905240525f8a9b47d43e08d4be7a4` |
| cbsigma | cB-Sigma enip 0.2.1 (`49d9fb24`) | both | `sha256:2eeb9fff4d5f8d5381e803fa0f40a394fd62b2403f6b91552101dd2a8c720507` |

### Engines

Counted as engines, not as adapters. No adapter links the library of
another one.

| | Engines | Which |
|---|---|---|
| Independent engines | 13 | all of the table above |
| Originators that speak Logix tags | 10 | cpppo, pycomm3, libplctag, gologix, pylogix, etherip, rseip, node-ethernet-ip, go-ethernet-ip, enip |
| Targets that serve Logix tags | 4 | cpppo, ab_server, gologix, enip |
| The same project in both roles | 4 | cpppo; libplctag and its ab_server; gologix; enip. A pass of such a pair is one engine against itself |
| Our own stack (`otfabric`) | 1 | not independent, counted apart |

Results that the harness documents (`docs/COMPATIBILITY.md`): the
references among themselves on v0.10.6, 2026-12-24, arm64: 402 pass, 0
fail, 45 known differences, 814 not applicable. Our stack with the
references, go-ethernetip v0.21.0 on harness v0.10.5: 612 pass, 0 fail, 56
known, 971 not applicable. No run of our stack on v0.10.6 is recorded.

## 2. Sources

| Source | State | Used for |
|---|---|---|
| Logix 5000 Controllers Data Access, **1756-PM020H-EN-P**, March 2022, 82 pages | **Read.** The copy is the one in the module of go-ethernet-ip that the harness pins (`loki-os/go-ethernet-ip@535f7975`, SHA-256 `403b0596f11810d24104aba8683d927b1e029b8edd4004ed93a9afa9ed562fcf`). It was not compared with a download from Rockwell | Tag services, Symbol and Template objects, layout examples, change detection |
| Logix 5000 Controllers Import/Export, 1756-RM014 | **Not read as a whole.** literature.rockwellautomation.com refuses automated downloads (HTTP 403). Pages 42 and 46 of revision D (September 2025) as the maintainer read them in an index | L5X elements, data forms and which one counts |
| Logix 5000 Controllers I/O and Tag Data, 1756-PM004 | Not read, same reason | External access |
| Logix 5000 Controllers Design Considerations, 1756-RM094 | Not read, same reason | Data types, alignment advice |
| `TypeEncode_CIPRW.pdf` (named on page 34 of 1756-PM020H) | Not read, same reason | How the structure handle is calculated |
| Three L5X exports, see [testdata/l5x](../testdata/l5x/README.md) | In the repository | What Studio 5000 34, 35 and 36 write |
| Recordings | In the repository | TIMER and COUNTER templates of a 1756-L63 (class A); class 0xAC answered by Logix-like targets (class C) |
| More recordings | [Committed](../testdata/captures/README.md), three of them as excerpts | Tag lists and module-defined templates of an unidentified Logix controller (class C); templates RSLogix 5000 writes to a 1756-L61 of firmware 16.20 (class A) |

What 1756-PM020H says and the library does not use yet:

| Statement | Page |
|---|---|
| A client reads attributes 1, 2, 3, 4 and 10 of class 0xAC, instance 1, from time to time. When a value differs, it reads the symbols and templates again. The read may go in one Multiple Service Packet with Read Tag, and **never with a write**. Before a write it checks, and after the write it checks again. Status 0x05 means that a download is in progress, 0x10 that the controller is locked | 51 to 53 |
| A tag with External Access None is not in the tag list and cannot be accessed. A structure with such a member cannot be read as a whole, and one with a Read Only member cannot be written as a whole. The other members stay accessible by name | 12, 33, 40 |
| Predefined, module-defined and Add-On-defined structures, and user-defined ones that contain them, are not to be accessed as a whole: their rules for host members and BOOLs are "beyond the scope" of the manual. Their atomic members are accessed by name | 32, 33, 37 |
| Rules to tell user tags from system tags: bit 12, the ranges of bits 0 to 11, names with `__` or a colon, and the same for the template name and its first member, also in nested structures | 43 |
| The structure handle is not unique: some changes of position give the same value. The template has to be read and understood | 34 |
| A BOOL of a user-defined type is a bit of a hidden SINT whose name starts with `ZZZZZZZZZZ`; pad octets are sent on the wire. Two complete examples with all octets: STRUCT_B (32 octets, handle 0x9ECD) and STRUCT_A (16 octets, handle 0xFAC1) | 47 to 50, 61, 62 |
| A program-scoped tag "cannot be directly accessed" | 12 |

The last line needs care: the references read `Program:Main.Tag`, and no
case of the harness and no test of `interop/` names a program. The row of
[INTEROPERABILITY.md](../INTEROPERABILITY.md) that calls Read Tag and
Write Tag interop verified lists program scope and three dimensions with
the parts that ran. The row is split when the cases of H4 exist; until
then program scope is "as the references do, end to end only".

**No general rule for offsets** is in 1756-PM020H: it has examples. In
STRUCT_B an INT array comes at offset 4 after one host SINT, so the rule
is not the alignment of a C compiler. The manual sends the reader to the
import/export manual for the encoding of structures (page 49).

## 3. Where we are

### go-ethernetip v0.21.0

| Area | Has | Evidence | Missing for the roadmap |
|---|---|---|---|
| Encapsulation, CIP, Class 0/1/3, objects, EDS | See [FEATURE-STATUS.md](FEATURE-STATUS.md) | Run, recordings | Nothing. To be kept as it is |
| Tag services (client) | Read, write, fragmented forms, Read-Modify-Write; names with program, indices, members, bits, module tags | Run; recordings (class A: BOOL tags of a Micro850, bit writes by instance to a 1756-L63; class C: bit writes in Multiple Service Packets) | Per-item outcomes for more than reads; no write is sent twice (to be shown by tests) |
| Several tags | `logix.Client.ReadMany`: one element of each, reads only | Run (pycomm3 against the emulation) | Counts, writes, mixed outcomes |
| Tag list | `logix.Client.ListTags`: name, type, dimensions (attributes 1, 2, 8), one scope per call | Run | External access; the rules of page 43; all programs in one call |
| Templates | `logix.Client.Template` (attributes 1, 2, 4, 5, Read Template), `logix.Template.Decode`, cache without an end | Run (enip target; e2e) | Comparison with a declared type; a cache that ends with the connection or a change |
| Structures as values | `logix.Client.DecodeStruct`: first element, read only | Run | Go types, encoding, writes that leave hidden members and pad alone |
| Change detection | Nothing. Class 0xAC is only named as an object that the server does not hold | Official (pages 51 to 53) | All of it |
| Built-in structures | STRING | Run | TIMER, COUNTER, CONTROL: by member; whole only read, by the recorded templates |
| Emulation | `logix.TagServer`: tags, templates with offsets given by the application, program scope, three dimensions, instance addressing, `CheckRead` and `CheckWrite` | Run | Aliases; access by tag and by member; constants; hidden tags; class 0xAC; several values changed together; a database replaced as a whole |
| Engineering files | EDS: parser, validation, Go generation | Fuzzed, one independent file | L5X |

The tag list of the emulation answers attributes 3, 5, 6, 7 and 10 with
zeros. No source in the repository says what they are.

### ethernetipctl v0.13.0

| Area | Has | Missing for the roadmap |
|---|---|---|
| Tags | `tag read`, `decode`, `list`, `types`, `write` (atomic types and STRING; `--yes`) | Several tags in one command (exit code 7 is defined and unused); structures as input; a check of the type before a write |
| Simulator | `adapter` with a YAML or JSON model: identity, assemblies, tags, templates with handles and offsets written by hand, access per tag | A project as input; start values of structures; aliases; scenarios; a readiness check; **it lets every client in** (it listens on 127.0.0.1 by default) |
| Engineering files | `eds inspect`, `validate`, `generate`, `codegen` | `project` commands, `generate go` |
| Workflows | — | Snapshots, comparison, watch |
| Distribution | Seven archives with checksums, get.otfabric.io | A container image |
| Tests | Unit, in-process end to end, fuzz, 32-bit | No suite against independent implementations |

Found on the way, to be checked before it is changed: `forward-open` and
`forward-close` read the route from the environment, while the commands
that change a device do not; the help of `adapter` leaves out the event
`tag-refused`.

### ethernetip-interop v0.10.6

Contract 1.0 has 21 cases. For Logix they are: read of scalars (no BOOL),
fragmented read and write, write of array elements, and the tag list by
count and by the names of structure types.

No case covers:

- values of structures, members (`Pump.Speed`, `Fans[1].Speed`), nested
  user-defined types;
- program scope, in the list or in a read or write;
- BOOL values, BOOL arrays, STRING values, bit writes;
- arrays of more than one dimension;
- read-only, refused or hidden tags; aliases;
- TIMER, COUNTER, CONTROL;
- error answers (unknown tag, wrong type, out of range), mixed outcomes
  in a Multiple Service Packet, a fragment sequence that fails;
- a tag list in several answers, instance addressing as a case of its
  own, a schema that changes, a connection that ends in an operation.

The fixture schema cannot say them either: tag names allow no program,
`count` is one number, and there is no field for access or alias. Nested
types are allowed and no fixture uses them.

Capabilities that the references have and their adapters do not declare
(source read, to be run before they count):

| Engine | Natively | Declared |
|---|---|---|
| ab_server 2.7.3 | templates of flat types (`--udt`), arrays of three dimensions, Read-Modify-Write | no templates, no Read-Modify-Write |
| cpppo 6.1.0 | tag list and templates, with program scope | neither |
| enip 0.2.1 | read-only tags (status 0x0F, external access in the list) | not in the contract |

Among the independent targets, only **enip** can serve nested
user-defined types and program scope from a fixture with small changes
to its adapter. **cpppo** can be a second one, with a layout of its own.
**ab_server** adds flat types, three dimensions and Read-Modify-Write.
All of this is source read: the first step of H4 and H5 is a run.

## 4. What the references have and we have not

The union of what the engines do natively, for the workflows of the
roadmap. A feature of a wrapper around an engine does not count.

| Function | Who has it | Evidence | go-ethernetip |
|---|---|---|---|
| A structure read and written as a typed value of the language | pycomm3, gologix, rseip (in the adapter), enip | Run for the tag list; source read for values | Read only, as a list of fields |
| External access in the tag list | pycomm3 (reads it), enip (serves it) | Source read | No |
| Read-only tags in a target | enip | Source read | By a callback of the application |
| Tags of all programs | pycomm3, pylogix, gologix, libplctag | Source read | One program per call |
| L5X: tags and their values | gologix (`l5x`) | Run here (v0.44.0-beta): it reads the scalar tags of its own test export; it takes the second data element by position, so a file with one data form gives nothing; it fails on the SFC elements of a version 34 controller export | No |
| Templates of flat types in a target, three dimensions | ab_server | Source read | Yes |
| Change detection by class 0xAC | none found | Official; class C recordings | No |

No reference does these, and the roadmap adds them as our own work:
bindings that are checked against the device, a project as a simulator,
snapshots.

## 5. Gaps

Size: S is one small pull request, M one, L more than one. "Where" says
how it is verified: **e2e** is our client against our emulation, **peer**
an independent engine in the harness, **doc** a vector from 1756-PM020H,
**rec** a recording.

### Library

| ID | Gap | Source | Where verified | Size | Milestone |
|---|---|---|---|---|---|
| L1 | Change detection: read and compare class 0xAC; the emulation serves it and counts | Official, pages 51 to 53 | doc, e2e, rec (class C). **No peer has it** | M | M1 |
| L2 | Tag list with external access and the rules for user tags; tags with access None are not listed by the emulation | Official, pages 40 and 43. The number of the attribute: source read (pycomm3, enip) | e2e; peer once enip and pycomm3 ran it | S | M1 |
| L3 | Go types for tags: a struct is compared with the template of the device before the first value; members read by name; writes only where the layout is known; hidden members and pad are never written | Official, pages 33 to 50 | doc (STRUCT_A, STRUCT_B), e2e, peer (enip nested, ab_server flat; pycomm3, rseip, node-ethernet-ip and enip read the same values from our target) | L | M1 |
| L4 | Whole structures refused where the manual says so (predefined, module, Add-On; members with restricted access) | Official, pages 33 and 37 | e2e | S | M1 |
| L5 | Several tags with one outcome each, also for writes and counts; a write whose outcome is unknown is not sent again | Official, page 31 (format); page 51 (grouping) | e2e with faults, peer (pycomm3, enip) | M | M1 |
| L6 | Templates and tag lists are dropped with the connection or a change of L1, and read again before the next write | Official, page 52 | e2e | S | M1 |
| L7 | TIMER, COUNTER, CONTROL: members by name; the whole value only read and only by the recorded templates | Official, page 37; recording class A (1756-L63, firmware 15.4) | rec, e2e | S | M1 |
| L8 | Polling of chosen tags, named polling | — | e2e | S | M1 or M4 |
| L9 | L5X reader, validation, comparison, schema fingerprint ([ADR 0002](adr/0002-l5x-project-model.md)) | Exports; 1756-RM014 when it is available | Three exports and written fixtures, fuzz | L | M2 |
| L10 | Go code from a project | L3, L9 | Kept copies that compile; used against the twin | M | M2 |
| L11 | Emulation: aliases on the storage of their target, access by tag and member, constants, class 0xAC, several values together, a database replaced | Official for access and 0xAC; exports for aliases | e2e, peers as clients | L | M3 |
| L12 | Twin: a project and a scenario as a simulated controller, faults | L9, L11 | Peers as clients, generated code | L | M3 |
| L13 | Snapshots of data | L1, L3 | e2e, twin | M | M4 |

### Command line tool

| ID | Gap | Size | Milestone |
|---|---|---|---|
| C1 | `project inspect`, `validate`, `compare` | M | M2 |
| C2 | `generate go --project` | S | M2 |
| C3 | Several tags in one command, with one outcome each | S | M1 |
| C4 | `adapter --project --scenario --check` | M | M3 |
| C5 | The simulator admits named clients only, unless told otherwise. A change of behaviour | S | M3 |
| C6 | Image `ghcr.io/otfabric/ethernetipctl`, amd64 and arm64 | M | M3 |
| C7 | A suite against independent clients, with pinned digests | M | M3 |
| C8 | `snapshot` commands, watch | M | M4 |

### Harness

| ID | Gap | Size | Milestone |
|---|---|---|---|
| H1 | go-ethernetip pins v0.10.6 | S | M1 |
| H2 | Contract 1.1: tag names with a program, dimensions, access, alias in the fixture schema | M | M1 |
| H3 | Fixture with nested types, program scope, access and dimensions, from the same declarations as the L5X fixture | S | M1 |
| H4 | Cases for the list of section 3: structure values, members, program scope, BOOL, STRING, bit writes, dimensions, refused access, mixed outcomes, error answers, a list in several answers | L | M1 |
| H5 | Declare what ab_server and cpppo serve natively, after a run | M | M1 |
| H6 | The own adapter offers Read-Modify-Write, several tags and program scope | S | M1 |
| H7 | Documents that disagree with the code (README "four images", three lines of CAPABILITIES.md and COMPATIBILITY.md) | S | M1 |
| H8 | Independent clients against the twin image | M | M3 |

### Parked

No work until a source or a need appears.

| ID | What | Why |
|---|---|---|
| P1 | Offsets of a user-defined type from its declaration alone | No general rule is published. See [L5X-MAPPING.md](L5X-MAPPING.md). What examples and recordings show is a [simulated layout](L5X.md#simulated-layout); a recording of a project whose types have 64-bit members, arrays of structures and an INT after BOOLs would close most of the rest |
| P2 | Layout of predefined, module-defined and Add-On-defined structures | The manual puts it beyond its scope |
| P3 | Calculation of the structure handle | `TypeEncode_CIPRW.pdf` not read |
| P4 | The status of a write to a read-only or constant tag on a controller | Not in 1756-PM020H; enip uses 0x0F (source read) |
| P5 | L5K and CSV import; ACD files | No use case yet; ACD is a closed format |
| P6 | Parameter and File objects, Get_Connection_Data | No source in the repository |
| P7 | PCCC, Micro800, MicroLogix as profiles | Other families; only on demand |
| P8 | CIP Security beyond TLS | [ADR 0001](adr/0001-dtls-adapter-module.md) |

## 6. Where each planned feature is verified

| Feature | Independent target | Independent originator | Our own ends | Other |
|---|---|---|---|---|
| Typed read of a nested user-defined type | enip | pycomm3, rseip, node-ethernet-ip, enip read our target | e2e | STRUCT_A and STRUCT_B of the manual |
| Typed write | enip | pycomm3, rseip | e2e | — |
| Flat types, three dimensions, bit writes | ab_server (after H5) | pycomm3, pylogix, libplctag, rseip, node-ethernet-ip | e2e | Recording (bit writes, class C) |
| Program scope | enip, cpppo (after H5) | pycomm3, pylogix, gologix, libplctag | e2e | — |
| Refused access | enip | pycomm3 | e2e | — |
| Mixed outcomes of several tags | enip, cpppo | pycomm3 | e2e with faults | — |
| Change detection | none | none | e2e | The manual; recording class C |
| Aliases | none (enip has base tags only) | every originator reads an alias as a tag | e2e | Exports |
| L5X reader | — | — | Unit, fuzz | Three exports; gologix reads part of them |
| Twin from a project | — | pycomm3, libplctag, pylogix, gologix, rseip, node-ethernet-ip, enip, EEIP.NET for the assemblies | e2e, generated code | — |

Change detection and aliases have no independent implementation on the
other side. They are verified against the manual and by our own ends, and
the documents will say so.

## 7. What Wireshark dissects and the library does not

A comparison on 2026-12-30 of the dissectors for EtherNet/IP, CIP, CIP
Motion, CIP Safety and PCCC of Wireshark (revision `f5ed489a`) with the
library. Wireshark is a decoder written by others, not a specification: a
row is a lead, and work on it needs a source of its own that
[AGENTS.md](../AGENTS.md) accepts. It is also GPL: nothing of it is copied
here. No row widens a milestone of the roadmap.

| Priority | Area | Wireshark has, the library has not |
|---|---|---|
| P0 | Logix objects and services | nothing found. The Symbol, Template and Program Name objects, 0x55 replies and template definitions are decoded by the library and not by Wireshark. General status codes: none missing |
| P1 | Connection Manager | Concurrent Forward_Open and Forward_Close (0x5C, 0x5E); the contents of Get_Connection_Data, Search_Connection_Data and Get_Connection_Owner (0x56, 0x57, 0x5A), which are names in the catalog only |
| P1 | Extended status of the Connection Manager | names for 0x031F, 0x0801 to 0x080F (safety) and 0x0916 to 0x091B (ingress and egress). The number is always reported; only its name is missing |
| P1 | Path segments | the key of format 5 (with a serial number), 32-bit class and attribute, extended logical segments, the symbolic forms of segment 0x60, data type segments in a path, the contents of the safety network segment. The decoder refuses the forms it does not know (`cip.ErrMalformed`) or keeps their octets |
| P1 | Encapsulation | command 0xC8 (start of DTLS) and status 0x6A; items 0x0086, 0x0087, 0x0088 and 0x8003. An unknown item is kept as octets |
| P1 | PCCC | commands, functions, file types and status codes of the PCCC object (0x67). The library carries PCCC as octets (parked, P7) |
| P1 | Class 1 I/O | no difference for Class 0/1 data; Wireshark names the fields of CIP Motion and Safety data, see P3 |
| P2 | DLR | the DLR object's attributes and the ring's own Ethernet frames, which do not reach a TCP or UDP library |
| P2 | QoS, File, Parameter, Time Sync, LLDP | attributes and services decoded by name; the library reads them as octets by number (parked, P6) |
| P2 | TCP/IP Interface, Ethernet Link | attributes added in later editions (ports, address conflicts, quick connect, interface counters) by name |
| P2 | Other objects | names of the classes 0x45, 0x49 to 0x5C, 0x67, 0xF9, 0xFA, 0x100 to 0x108 and 0x10B to 0x113; services of Connection Configuration (0xF3) and Modbus (0x44); device types 0x30 and 0x33 to 0x3E; energy and redundancy (PRP, HSR) objects |
| P3 | CIP Motion | the Motion Axis object and its cyclic data. For recognition only |
| P3 | CIP Safety | Safety Supervisor and Validator, the safety forms of Forward_Open and of I/O data. For recognition only: a safety function needs a certified stack |

What the examined recordings show and neither the library nor its
emulation does, next to section 5:

| Gap | Source | Milestone |
|---|---|---|
| The server refuses a Class 3 Forward_Open to `@2/1` with a connection point, which a Logix controller accepts | rec (class C) | closed in M5: the point 1 is accepted, the only one with a source |
| The emulation answered 0 for Symbol attribute 7; a controller answers the octets of an element | rec (class A and C) | closed with L11 |
| The emulation gives a BOOL tag no bit position, writes no letters after a type's name, and takes no member number | rec (class C) | if a client needs it; not with L11 |
| No recording has the external access of a tag, an alias, an Add-On-Defined type or a tag list in several replies | — | [a project with its recording](../testdata/captures/README.md#a-project-with-its-recording) |
