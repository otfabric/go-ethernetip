# Interoperability and protocol coverage

What go-ethernetip implements, how each part is tested, and the results
against the independent implementations of
[otfabric/ethernetip-interop](https://github.com/otfabric/ethernetip-interop).

Status legend:

- **Implemented** — in the library, with unit tests.
- **Tested** — also exercised end to end between the library's own ends, in
  CI (the rows that say so: "Tested (e2e)").
- **Interop verified** — also passed against at least one independent
  implementation, in the [interop matrix](#interop-matrix).
- **Partial** — implemented with the restriction named.
- **Not implemented** — absent; the reason is given.
- **Certified** — passed a certification by ODVA or a test lab. Nothing is:
  go-ethernetip is not conformance tested and makes no such claim.

The ODVA specifications are not available to this project (see
[docs/STANDARDS.md](docs/STANDARDS.md)): behaviour follows public sources
and the reference implementations, and the codes are listed with their
sources in [CATALOG.md](CATALOG.md).

## Protocol coverage

### Encapsulation (TCP and UDP 44818)

| Feature | Originator (client) | Target (server) | Status |
|---|:-:|:-:|---|
| Header, length and boundary validation, `ReadPacket` with a size limit | ✅ | ✅ | Interop verified |
| RegisterSession / UnRegisterSession (protocol version 1, options 0) | ✅ | ✅ | Interop verified |
| NOP | — | ✅ (no answer) | Implemented |
| ListIdentity over TCP | ✅ | ✅ | Interop verified (OpENer, cpppo, pycomm3) |
| ListIdentity over UDP, unicast and broadcast; reply delay of the sender context | ✅ (`Discover`) | ✅ (`WithDiscoveryDelay`) | Interop verified (OpENer, cpppo, EIPScanner, pycomm3) |
| ListServices | ✅ | ✅ | Interop verified (OpENer) |
| ListInterfaces | ✅ | ✅ (no interfaces) | Implemented |
| SendRRData (unconnected) | ✅ | ✅ | Interop verified |
| SendUnitData (connected) | ✅ | ✅ | Interop verified (OpENer, cpppo, pycomm3) |
| Sender context correlation, several requests in flight | ✅ | ✅ (in order per session) | Implemented |
| Encapsulation status codes | ✅ (`*EncapError`) | ✅ | Implemented |
| Common packet format: null, connected and sequenced address, connected and unconnected data, identity, services, Sockaddr Info O->T and T->O | ✅ | ✅ | Interop verified |
| Encapsulation inactivity timeout (TCP/IP attribute 13) | — | ✅ | Implemented |
| EtherNet/IP over TLS (TCP 2221; TLS support, not CIP Security) | ✅ | ✅ | Implemented: TLS 1.2 and 1.3 against OpenSSL in both roles, the stream decoded by Wireshark ([below](#ethernetip-over-tls)); no EtherNet/IP peer that implements it |
| IndicateStatus, Cancel | — | answered "invalid command" | Not implemented: legacy commands |

### CIP

| Feature | Status |
|---|---|
| Elementary data types (BOOL ... STRINGI): codes, sizes, value encoding | Implemented |
| STRING, SHORT_STRING, STRING2 (UCS-2) | Implemented |
| EPATH: logical segments (class, instance, member, connection point, attribute, service; 8/16/32-bit, padded and packed), port segments (extended port and link address), electronic key (format 4, compatibility), ANSI extended symbol, simple data segment, network segments | Interop verified (16-bit segments from EIPScanner, 8-bit from the others, symbols from pycomm3 and cpppo, keys against OpENer's) |
| Message Router requests and responses, general and additional status | Interop verified |
| Multiple Service Packet | Interop verified (EIPScanner, cpppo, pycomm3 multi-tag); OpENer has none |
| Get_Attribute_Single, Set_Attribute_Single, Get_Attributes_All | Interop verified |
| Set_Attributes_All | Implemented (client); server objects define it where they have one |
| Get_Attribute_List | Implemented (client, `server.StandardObject`) |
| Reset (Identity, types 0 and 1) | Implemented |
| Unconnected_Send (routing) | Interop verified (pycomm3 `get_module_info`, cpppo routed tags; the library against cpppo) |
| Forward_Open, Large_Forward_Open, Forward_Close | Interop verified (OpENer, EIPScanner, pycomm3, cpppo) |
| Forward_Open size negotiation (`ConnectionOptions.NegotiateSize`) | Checked by hand against libplctag's ab_server 2.7.3 (2026-12-12): with `--no_large_fo` a Large_Forward_Open is refused 0x08 and the connection opens as a 511-octet Forward_Open; with `--reject_size=1 --supported_size=300` the refusal 0x01/0x0109 offers 300 octets and the connection opens with them; with both flags, in three Forward_Opens. Not in the automated matrix |
| Connection Manager extended status codes | Implemented; refusals interop verified against OpENer and EIPScanner |
| Fragmentation of Logix reads and writes | Interop verified (pycomm3, cpppo) |
| Get_Connection_Data, Search_Connection_Data, Get_Connection_Owner | Not implemented (diagnostic services) |

### Objects (server)

| Object | Class | Instance attributes | Services | Status |
|---|---|---|---|---|
| Identity | 0x01 | 1-7 (Get_Attributes_All), 8 | GAS, GAA, GAL, Reset | Interop verified |
| Message Router | 0x02 | 1 (object list), 2, 3 | GAS, GAA, Multiple Service Packet | Interop verified |
| Assembly | 0x04 | 3 (data), 4 (size) | GAS, SAS (output and configuration, unless owned), GAA | Interop verified |
| Connection Manager | 0x06 | 1-8 (counters) | Forward_Open, Large_Forward_Open, Forward_Close, Unconnected_Send, GAS, GAA | Interop verified |
| Port | 0xF4 | 1-4, 7 | GAS, GAA | Implemented |
| TCP/IP Interface | 0xF5 | 1-6, 8, 9, 13 (8 and 13 settable) | GAS, GAA, SAS | Implemented |
| Ethernet Link | 0xF6 | 1-3, 7-10 | GAS, GAA | Implemented |
| User objects | any | any | `server.Object` / `server.NewObject` | Implemented |
| Parameter, File, QoS, DLR, CIP Security objects | — | — | — | Not implemented |

Every class has the class attributes 1 (revision), 2 (max instance), 3
(number of instances), 6 and 7 (max attribute IDs).

### Connections

| Feature | Scanner (originator) | Server (target) | Status |
|---|:-:|:-:|---|
| Class 3 connected explicit messaging, duplicate detection by sequence count | ✅ | ✅ | Interop verified (OpENer, cpppo as targets; pycomm3 as originator) |
| Class 1 cyclic I/O, point-to-point | ✅ | ✅ | Interop verified (the scanner against OpENer, gologix and cB-Sigma enip; EIPScanner and EEIP.NET against the server) |
| Class 0 I/O | ✅ | ✅ | Tested (e2e) |
| Real-time formats: 32-bit run/idle header, modeless, heartbeat | ✅ | ✅ | Interop verified (header O->T, modeless T->O, heartbeats) |
| Real-time format: zero length (a packet means run) | ✅ | — | Implemented; the codec is tested |
| Run/idle | ✅ | ✅ | Tested (e2e) |
| Sequence handling (encapsulation sequence, Class 1 sequence count, serial arithmetic) | ✅ | ✅ | Interop verified; chaos tested |
| Connection timeout (RPI × 4 << multiplier) and recovery | ✅ (`Reconnect`) | ✅ | Tested (e2e: both ends) |
| Exclusive owner, input only, listen only | ✅ | ✅ | Interop verified (OpENer: listen-only next to a multicast owner on one endpoint; EIPScanner and EEIP.NET: exclusive owner, input only; cpppo: input only; EEIP.NET: listen-only next to a multicast owner; gologix as target: exclusive owner, input only) |
| T->O multicast, shared production, CIP default multicast addresses | ✅ | ✅ | Interop verified (OpENer as target; EEIP.NET as originator) |
| Change-of-state trigger | — | ✅ | Implemented |
| Application trigger | — | Class 3 only | Partial |
| Configuration data segment | ✅ | ✅ | Interop verified (the scanner against OpENer; EIPScanner against the server) |
| Electronic key check | ✅ | ✅ | Implemented |
| Sockaddr Info items (non-default I/O ports) | ✅ | ✅ | Implemented |
| Class 2, redundant owner, CIP Safety, scheduled priority enforcement | — | — | Not implemented |

### Logix extensions (vendor specific, package `logix`)

| Feature | Client | Emulation | Status |
|---|:-:|:-:|---|
| Read Tag, Write Tag (symbolic, program scope, arrays up to 3 dimensions, structure members, BOOL members) | ✅ | ✅ | Interop verified (pycomm3 and cpppo against the emulation; the client against cpppo) |
| Read/Write Tag Fragmented | ✅ | ✅ | Interop verified |
| Read-Modify-Write (bits of integers, BOOL array elements) | ✅ | ✅ | Interop verified (pycomm3, pylogix, eip-rs, node-ethernet-ip and libplctag against the emulation; cpppo has none, and ab_server serves it since 2.7.3, but no case runs the client against it) |
| Multiple tags in one Multiple Service Packet | ✅ | ✅ | Interop verified (pycomm3) |
| Instance addressing (Symbol object) | — | ✅ | Implemented |
| Tag list (Get Instance Attribute List, 0x55) | ✅ | ✅ | Interop verified (pycomm3, pylogix, libplctag, gologix, eip-rs and node-ethernet-ip against the emulation; the client against cpppo, ab_server, gologix and cB-Sigma enip) |
| Templates (attributes, Read Template), structures and STRING | ✅ | ✅ | Interop verified (pycomm3 and eip-rs read and write structures, members and STRINGs of the emulation; node-ethernet-ip reads them; e2e for the client) |
| Program name (0x64) | ✅ | ✅ | Interop verified (pycomm3) |

### Electronic Data Sheets

Parser (sections, entries, strings, datasets, comments), typed views of
[File], [Device], [Params] with enumerations, [Assembly], [Connection
Manager]; validation; canonical formatting; building an EDS from a
description; generation of Go code. Fuzzed. There is no machine-readable
conformance corpus; the grammar follows eds_pie (MIT) and published EDS
files.

One independent generator is tested. `TestCpppoEDS` (interop suite) parses
the EDS that cpppo 6.1.0 writes for an input-only connection (the cpppo
image's `print-eds`, since ethernetip-interop v0.10.0) for the `opener-sample` and
`adapter` fixtures. It checks the identity, the Class 1 connection (path,
sizes, format) and the assembly against the fixture, and that formatting
and parsing again gives the same text. This shows that the parser reads
cpppo's output; it is not evidence for EDS files of other vendors.

## Recorded traffic of real devices

Captures recorded by others between real Rockwell devices and Rockwell
or other software ([testdata/captures](testdata/captures/README.md), machine-readable
in [coverage.json](testdata/captures/coverage.json)). They are evidence of
how these devices behave, not a test against a live device and not a
conformance claim. Devices identified by their own answers (class A): a
1756-L63/A ControlLogix, firmware 15.4, behind its EtherNet/IP module
(RSLinx, RSLogix 5000, FactoryTalk), a 1756-ENBT/A, firmware 4.3, a
Micro850 2080-LC50-48QBB, firmware 12.11, a MicroLogix 1400, and a
1756-L61/B ControlLogix, firmware 16.20 (RSLogix 5000). Other
files are of unidentified targets (class C), or of the same Micro850's
laboratory without its identity (class B).

| Message | Request encoded as recorded | Reply decoded | Client against the recording | Server answers as the device |
|---|:-:|:-:|:-:|:-:|
| ListIdentity (1756-ENBT/A), ListServices, ListInterfaces, RegisterSession | ✅ | ✅ | ✅ | ✅ (socket address normalized) |
| Identity Get_Attributes_All through Unconnected_Send (port 1, link 0) | ✅ | ✅ | ✅ | ✅ (since v0.6.0: the SendRRData timeout is echoed) |
| Identity Get_Attribute_Single (status), Get_Attribute_List of an unknown 16-bit class (0x05) | ✅ | ✅ | — | ✅ |
| Identity attributes 0x65/0x66, Message Router class list, command 0x0001 | ✅ (0x65/0x66) | ✅ | ✅ (0x65/0x66) | differs: vendor-specific, see the README |
| Forward_Open Class 3 (RSLinx: 500 octets, RPI 8 s), Forward_Close | ✅ | ✅ | ✅ | ✅ (target's connection ID normalized) |
| Forward_Open Class 1, T->O multicast, Sockaddr Info (class C) | ✅ | ✅ | ✅ | ✅ (IDs and socket addresses normalized) |
| Logix Template object: COUNTER and TIMER of the 1756-L63 | ✅ (since v0.6.0) | ✅ | ✅ | not compared (Get_Attributes_All of a template not implemented) |
| Class 0xAC, change detection: Get_Attribute_List and Get_Attributes_All of the 1756-L63 (class A) | ✅ | ✅ (request) | ✅ (the five attributes of the manual, put together from the recorded values) | not compared (the emulation's values are its own) |
| Logix symbolic Read_Modify_Write_Tag of a bit (class C) | ✅ | ✅ | ✅ | ✅ (on SINT tags; the recorded tags' type is unknown) |
| Class 1 I/O datagrams (class C) | ✅ | ✅ | — | — |
| Logix symbolic Read Tag and Write Tag of BOOL tags (Micro850) | ✅ | ✅ | ✅ | ✅ emulation (since v0.6.0: a written 0xFF reads back as 1) |
| Micro850: ListServices, Identity, Class 3 Forward_Open/Forward_Close | ✅ | ✅ | ✅ | ✅ (ListServices capabilities, Identity Get_Attributes_All and the SendRRData timeout differ: device-specific) |
| MicroLogix 1400: Class 3 Forward_Open (reserved octets non-zero), Forward_Close; PCCC Execute | ✅ | ✅ | — | ✅ Forward_Open/Close; PCCC not implemented |

Three more are not in the table, because they are not replayed as they were
recorded, or not whole
([coverage.json](testdata/captures/coverage.json) says how):
the tag lists and module-defined templates of an unidentified Logix
controller (class C), put into the order that the client asks for; ten
templates that RSLogix 5000 writes to a 1756-L61/B of firmware 16.20
(class A), served as if they were read; and one Large_Forward_Open request
without its reply (class C). No recording shows the external access of a
tag.

Rockwell-private objects (0x68 to 0x8E, 0xB2, 0x72) of the
recordings decode at the CIP level only; their services are not public.

## Interop matrix

<!-- interop-matrix:begin -->
<!-- Generated by internal/cmd/genmatrix from interop/results/matrix.json. DO NOT EDIT. -->

Run of 2027-01-01T16:42:40Z against otfabric/ethernetip-interop v0.11.0.

### go-ethernetip as originator (client, scanner) against the reference targets

| Feature | OpENer | EIPScanner | pycomm3 | cpppo | libplctag | gologix | pylogix | etherip | eip-rs | node-ethernet-ip | EEIP.NET | loki-os go-ethernet-ip | cB-Sigma enip |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| Class 1 I/O, T->O multicast | ✅ |  |  |  |  |  |  |  |  |  |  |  |  |
| Class 1 I/O, configuration data | ✅ |  |  |  |  |  |  |  |  |  |  |  |  |
| Class 1 I/O, exclusive owner, point-to-point | ✅ |  |  | N/A |  | ✅ |  |  |  |  |  |  | ✅ |
| Class 1 I/O, input only (heartbeat O->T) | ✅ |  |  |  |  | ✅ |  |  |  |  |  |  | N/A |
| Class 1 I/O, listen-only (multicast, next to its owner) | ✅ |  |  |  |  |  |  |  |  |  |  |  |  |
| Class 3 connected explicit messaging | ✅ |  |  | ✅ | N/A | N/A |  |  |  |  |  |  | ✅ |
| Error responses (unknown class, attribute) | ✅ |  |  |  |  |  |  |  |  |  |  |  |  |
| Forward_Open refusal (configuration size) | ✅ |  |  |  |  |  |  |  |  |  |  |  |  |
| Forward_Open refusal (connection size) | ✅ |  |  |  |  | N/A |  |  |  |  |  |  | ✅ |
| Forward_Open refusal (listen-only without owner) | ✅ |  |  |  |  |  |  |  |  |  |  |  |  |
| Get_Attribute_Single | ✅ |  |  | ✅ | N/A | N/A |  |  |  |  |  |  | ✅ |
| Get_Attributes_All (Identity) | ✅ |  |  |  | N/A | ✅ |  |  |  |  |  |  | ✅ |
| Large_Forward_Open | ✅ |  |  |  |  | N/A |  |  |  |  |  |  | ✅ |
| ListIdentity (TCP) | ✅ |  |  | ✅ | N/A | ✅ |  |  |  |  |  |  | ✅ |
| ListIdentity (UDP) | ✅ |  |  | ✅ | N/A | N/A |  |  |  |  |  |  | ✅ |
| ListServices | ✅ |  |  |  |  |  |  |  |  |  |  |  |  |
| Logix Read Tag (atomic types) |  |  |  | ✅ | ✅ | ✅ |  |  |  |  |  |  | ✅ |
| Logix Read Tag Fragmented (1200 octets) |  |  |  | ✅ | ✅ | N/A |  |  |  |  |  |  | ✅ |
| Logix Read Tag over Class 3 |  |  |  |  | ✅ | ✅ |  |  |  |  |  |  | ✅ |
| Logix Write Tag |  |  |  | ✅ | ✅ | ✅ |  |  |  |  |  |  | ✅ |
| Logix array of structures as a Go type, whole |  |  |  |  |  |  |  |  |  |  |  |  | ✅ |
| Logix bit write (Read Modify Write Tag) |  |  |  | N/A | ✅ | N/A |  |  |  |  |  |  | N/A |
| Logix change detection (class 0xAC) |  |  |  |  |  |  |  |  |  |  |  |  | N/A |
| Logix element of an array of structures as a Go type, by member |  |  |  |  |  |  |  |  |  |  |  |  | ✅ |
| Logix member of an array element, by name |  |  |  |  |  |  |  |  |  |  |  |  | N/A |
| Logix program tag as a Go type |  |  |  |  |  |  |  |  |  |  |  |  | ✅ |
| Logix read-only tag: refused before and by the server |  |  |  |  |  |  |  |  |  |  |  |  | ✅ |
| Logix several tags, one outcome each |  |  |  | ✅ | ✅ | ✅ |  |  |  |  |  |  | ✅ |
| Logix structure as a Go type, by member |  |  |  |  |  |  |  |  |  |  |  |  | ✅ |
| Logix structure as a Go type, whole |  |  |  |  |  |  |  |  |  |  |  |  | ✅ |
| Logix structure read (UDT) |  |  |  | N/A |  |  |  |  |  |  |  |  |  |
| Logix tag as a Go type |  |  |  | ✅ | ✅ | ✅ |  |  |  |  |  |  | ✅ |
| Logix tag list (0x55) |  |  |  | ✅ | ✅ | ✅ |  |  |  |  |  |  | ✅ |
| Logix tag list of all programs, with a read-only tag |  |  |  |  |  |  |  |  |  |  |  |  | ✅ |
| Logix tag list with external access (attribute 10) |  |  |  |  |  |  |  |  |  |  |  |  | ✅ |
| Logix tag list with templates (0x6C) |  |  |  |  |  |  |  |  |  |  |  |  | ✅ |
| Logix tag services | N/A |  |  |  |  |  |  |  |  |  |  |  |  |
| Logix write to a tag of unknown access: refused before it is sent |  |  |  |  | ✅ |  |  |  |  |  |  |  |  |
| Logix write without an answer: outcome unknown |  |  |  |  |  | ✅ |  |  |  |  |  |  |  |
| Multiple Service Packet | N/A |  |  | ✅ | N/A | N/A |  |  |  |  |  |  | ✅ |
| Set_Attribute_Single (assembly) | ✅ |  |  |  |  |  |  |  |  |  |  |  |  |
| Unconnected_Send routing | N/A |  |  |  |  |  |  |  |  |  |  |  |  |

### Reference originators against go-ethernetip's target (server, Logix emulation)

| Feature | OpENer | EIPScanner | pycomm3 | cpppo | libplctag | gologix | pylogix | etherip | eip-rs | node-ethernet-ip | EEIP.NET | loki-os go-ethernet-ip | cB-Sigma enip |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| Class 1 I/O, T->O multicast |  | N/A |  |  | N/A | N/A | N/A | N/A | N/A | N/A | ✅ | N/A | N/A |
| Class 1 I/O, configuration data |  | ✅ |  |  | N/A | N/A | N/A | N/A | N/A | N/A | N/A | N/A | N/A |
| Class 1 I/O, exclusive owner, point-to-point |  | ✅ | N/A | N/A | N/A | N/A | N/A | N/A | N/A | N/A | ✅ | N/A | N/A |
| Class 1 I/O, input only (heartbeat O->T) |  | ✅ |  | ✅ | N/A | N/A | N/A | N/A | N/A | N/A | ✅ | N/A | N/A |
| Class 1 I/O, listen-only (multicast, next to its owner) |  | N/A |  |  |  |  |  |  |  |  | ✅ |  |  |
| Class 3 connected explicit messaging |  | N/A |  |  | ✅ | ✅ | N/A | N/A | ✅ | ✅ | N/A | ✅ | ✅ |
| Class 3 connected explicit messaging (Large_Forward_Open) |  |  | ✅ |  |  |  |  |  |  |  |  |  |  |
| Error responses (unknown class, attribute) |  |  | ✅ |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Forward_Open refusal (configuration size) |  | ✅ |  |  |  |  |  |  |  |  |  |  |  |
| Forward_Open refusal (connection size) |  | ✅ |  |  | N/A | N/A | N/A | N/A | N/A | N/A | ✅ | N/A | ✅ |
| Forward_Open refusal (listen-only without owner) |  |  |  |  |  |  |  |  |  |  | ✅ |  |  |
| Get_Attribute_Single |  |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Get_Attribute_Single (16-bit logical segments) |  | ✅ |  |  |  |  |  |  |  |  |  |  |  |
| Get_Attributes_All (Identity) |  | ✅ |  |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Identity object (identity operation) |  |  |  |  | ✅ | N/A | ✅ | ✅ | N/A | ✅ | ✅ | N/A | N/A |
| Large_Forward_Open |  | ✅ |  |  | N/A | N/A | N/A | N/A | N/A | N/A | ✅ | N/A | N/A |
| ListIdentity (TCP) |  |  | ✅ | ✅ | N/A | ✅ | N/A | ✅ | ✅ | ✅ | N/A | ✅ | ✅ |
| ListIdentity (UDP) |  | ✅ | ✅ | ✅ | N/A | N/A | ✅ | ✅ | ✅ | ✅ | ✅ | N/A | ✅ |
| Logix BOOL array element write |  |  | ✅ |  | N/A | N/A | ✅ | N/A | ✅ | N/A | N/A | N/A | N/A |
| Logix Read Tag (64-bit types) |  |  |  |  | ✅ | ✅ | ✅ | N/A | ✅ | ✅ | N/A | ✅ | ✅ |
| Logix Read Tag (atomic types) |  |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | N/A | ✅ | ✅ |
| Logix Read Tag Fragmented (1200 octets) |  |  | ✅ | ✅ | ✅ | N/A | ✅ | N/A | ✅ | N/A | N/A | N/A | ✅ |
| Logix STRING read and write |  |  | ✅ |  | N/A | N/A | N/A | N/A | ✅ | ✅ | N/A | N/A | N/A |
| Logix Write Tag |  |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | N/A | N/A | ✅ |
| Logix Write Tag Fragmented (1200 octets) |  |  | ✅ |  | N/A | N/A | N/A | N/A | ✅ | N/A | N/A | N/A | ✅ |
| Logix bit write (Read Modify Write Tag) |  |  | ✅ |  | ✅ | N/A | ✅ | N/A | ✅ | ✅ | N/A | N/A | N/A |
| Logix members of nested structures and array elements |  |  |  |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | N/A | ✅ | ✅ |
| Logix multiple tags in one request (read-tags) |  |  |  |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | N/A | ✅ | ✅ |
| Logix nested structure read, whole |  |  |  |  | N/A | N/A | N/A | N/A | ✅ | ✅ | N/A | N/A | N/A |
| Logix program tag write |  |  |  |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | N/A | N/A | ✅ |
| Logix program tags |  |  |  |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | N/A | ✅ | ✅ |
| Logix read-only tag: write refused |  |  |  |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | N/A | N/A | ✅ |
| Logix structure read (UDT) |  |  | ✅ |  | N/A | N/A | N/A | N/A | ✅ | ✅ | N/A | N/A | N/A |
| Logix structure write (UDT) |  |  | ✅ |  | N/A | N/A | N/A | N/A | ✅ | ✅ | N/A | N/A | N/A |
| Logix tag list (0x55) |  |  |  |  | ✅ | ✅ | ✅ | N/A | ✅ | ✅ | N/A | ✅ | ✅ |
| Logix tag list (0x55) and LogixDriver open |  |  | ✅ |  |  |  |  |  |  |  |  |  |  |
| Logix tag list with structure and STRING tags |  |  | ✅ |  | N/A | N/A | N/A | N/A | ✅ | ✅ | N/A | N/A | N/A |
| Logix tag services |  | N/A |  |  |  |  |  |  |  |  |  |  |  |
| Multiple Service Packet |  | ✅ |  | ✅ | N/A | ✅ | N/A | N/A | ✅ | ✅ | N/A | ✅ | ✅ |
| Set_Attribute_Single (assembly) |  | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | N/A | ✅ | ✅ | ✅ | ✅ | ✅ |
| Unconnected_Send routing (backplane slot 0) |  |  | ✅ |  |  |  |  |  |  |  |  |  |  |

271 passed, 0 failed, 169 not applicable cells, from 474 test results.
A cell shows every test of the feature with that reference: a failure
outranks a pass, a pass a skip. N/A: the reference has the role but not
the feature. Empty: not exercised with that reference in that direction
(it lacks the role, or no case covers it yet).

Notes:

- **EEIP.NET, Class 1 I/O, configuration data** (reference originator): the adapter declares no client feature configData
- **EEIP.NET, Class 1 I/O, listen-only (multicast, next to its owner)** (reference originator): the owner is another EEIP.NET process; both have the data that the owner sends, echoed by the target
- **EEIP.NET, Class 3 connected explicit messaging** (reference originator): the adapter declares no client feature class3
- **EEIP.NET, ListIdentity (TCP)** (reference originator): the adapter declares no client feature listIdentityTcp
- **EEIP.NET, Logix BOOL array element write** (reference originator): the adapter has no write-tag operation
- **EEIP.NET, Logix Read Tag (64-bit types)** (reference originator): the adapter has no read-tag operation
- **EEIP.NET, Logix Read Tag (atomic types)** (reference originator): the adapter has no read-tag operation
- **EEIP.NET, Logix Read Tag Fragmented (1200 octets)** (reference originator): the adapter has no read-tag operation
- **EEIP.NET, Logix STRING read and write** (reference originator): the adapter has no write-tag operation
- **EEIP.NET, Logix Write Tag Fragmented (1200 octets)** (reference originator): the adapter has no write-tag operation
- **EEIP.NET, Logix Write Tag** (reference originator): the adapter has no write-tag operation
- **EEIP.NET, Logix bit write (Read Modify Write Tag)** (reference originator): the adapter has no write-tag operation
- **EEIP.NET, Logix members of nested structures and array elements** (reference originator): the adapter has no read-tag operation
- **EEIP.NET, Logix multiple tags in one request (read-tags)** (reference originator): the adapter has no read-tags operation
- **EEIP.NET, Logix nested structure read, whole** (reference originator): the adapter has no read-tag operation
- **EEIP.NET, Logix program tag write** (reference originator): the adapter has no write-tag operation
- **EEIP.NET, Logix program tags** (reference originator): the adapter has no read-tag operation
- **EEIP.NET, Logix read-only tag: write refused** (reference originator): the adapter has no write-tag operation
- **EEIP.NET, Logix structure read (UDT)** (reference originator): the adapter has no read-tag operation
- **EEIP.NET, Logix structure write (UDT)** (reference originator): the adapter has no write-tag operation
- **EEIP.NET, Logix tag list (0x55)** (reference originator): the adapter has no tag-list operation
- **EEIP.NET, Logix tag list with structure and STRING tags** (reference originator): the adapter has no tag-list operation
- **EEIP.NET, Multiple Service Packet** (reference originator): the adapter has no multiple-get operation
- **EIPScanner, Class 1 I/O, T->O multicast** (reference originator): EIPScanner does not join multicast groups
- **EIPScanner, Class 1 I/O, configuration data** (reference originator): a data segment at the end of EIPScanner's connection path
- **EIPScanner, Class 1 I/O, listen-only (multicast, next to its owner)** (reference originator): EIPScanner does not join multicast groups
- **EIPScanner, Class 3 connected explicit messaging** (reference originator): EIPScanner has no SendUnitData sender
- **EIPScanner, Forward_Open refusal (configuration size)** (reference originator): EIPScanner logs the refusal; the adapter reports refused
- **EIPScanner, Forward_Open refusal (connection size)** (reference originator): EIPScanner logs the refusal; the adapter reports refused
- **EIPScanner, Get_Attribute_Single (16-bit logical segments)** (reference originator): EIPScanner packs 16-bit class/instance/attribute segments
- **EIPScanner, Logix tag services** (reference originator): EIPScanner has no symbolic segments
- **EIPScanner, Multiple Service Packet** (reference originator): built by the adapter with EIPScanner's MessageRouterRequest
- **OpENer, Class 1 I/O, configuration data** (go-ethernetip originator): a data segment of 10 octets for configuration assembly 151
- **OpENer, Class 1 I/O, exclusive owner, point-to-point** (go-ethernetip originator): output 150 echoed to input 100 by the sample application
- **OpENer, Class 1 I/O, listen-only (multicast, next to its owner)** (go-ethernetip originator): listen-only connection point 153 opened while the exclusive owner's multicast production runs; both consume it on one endpoint. Closed after the owner: OpENer stops the production and drops the owner when a listen-only connection closes first
- **OpENer, Error responses (unknown class, attribute)** (go-ethernetip originator): OpENer answers 0x05 for an unknown class or instance, 0x14 for an attribute
- **OpENer, Forward_Open refusal (configuration size)** (go-ethernetip originator): OpENer answers 0x0129 (invalid configuration application path) where go-ethernetip's target answers 0x0126 (invalid configuration size)
- **OpENer, Logix tag services** (go-ethernetip originator): not a Logix controller
- **OpENer, Multiple Service Packet** (go-ethernetip originator): OpENer answers 0x08: not implemented
- **OpENer, Unconnected_Send routing** (go-ethernetip originator): OpENer answers 0x08: not implemented
- **cB-Sigma enip, Class 1 I/O, T->O multicast** (reference originator): the adapter declares no client feature multicast
- **cB-Sigma enip, Class 1 I/O, configuration data** (reference originator): the adapter declares no client feature configData
- **cB-Sigma enip, Class 1 I/O, exclusive owner, point-to-point** (go-ethernetip originator): opened, closed and opened again; the data that it consumes is not compared (enip has no call for it), only that it keeps the connection, which it ends without O->T packets
- **cB-Sigma enip, Class 1 I/O, exclusive owner, point-to-point** (reference originator): reference limitation: cB-Sigma enip v0.2.1 sends no Forward_Close for an I/O connection; fixed upstream after v0.2.1
- **cB-Sigma enip, Class 1 I/O, input only (heartbeat O->T)** (go-ethernetip originator): the server declares no inputOnly
- **cB-Sigma enip, Class 1 I/O, input only (heartbeat O->T)** (reference originator): the adapter declares no client feature inputOnly
- **cB-Sigma enip, Forward_Open refusal (connection size)** (go-ethernetip originator): O->T and T->O, each one octet short
- **cB-Sigma enip, Identity object (identity operation)** (reference originator): the adapter has no identity operation
- **cB-Sigma enip, Large_Forward_Open** (reference originator): the adapter declares no client feature largeForwardOpen
- **cB-Sigma enip, Logix BOOL array element write** (reference originator): the adapter declares no client feature readModifyWrite
- **cB-Sigma enip, Logix STRING read and write** (reference originator): the adapter declares no client feature templates
- **cB-Sigma enip, Logix bit write (Read Modify Write Tag)** (go-ethernetip originator): the server declares no readModifyWrite
- **cB-Sigma enip, Logix bit write (Read Modify Write Tag)** (reference originator): the adapter declares no client feature readModifyWrite
- **cB-Sigma enip, Logix change detection (class 0xAC)** (go-ethernetip originator): the server has no object of class 0xAC; Bind refuses without WithoutChangeCheck
- **cB-Sigma enip, Logix element of an array of structures as a Go type, by member** (go-ethernetip originator): element 0 only: enip v0.2.1 keeps one index for a whole path and applies it to the last member, so Fans[1].Speed is answered 0xFF/0x2105 (its own client and gologix get the same)
- **cB-Sigma enip, Logix member of an array element, by name** (go-ethernetip originator): reference defect: enip v0.2.1 refuses Axes[1].Cycles (0xFF/0x2105) and answers Axes[1].Samples[2] with success from Axes[0]
- **cB-Sigma enip, Logix nested structure read, whole** (reference originator): the adapter declares no client feature templates
- **cB-Sigma enip, Logix read-only tag: refused before and by the server** (go-ethernetip originator): enip answers 0x0F; what a controller answers is not in 1756-PM020H
- **cB-Sigma enip, Logix several tags, one outcome each** (go-ethernetip originator): an unknown tag among them
- **cB-Sigma enip, Logix several tags, one outcome each** (go-ethernetip originator): an unknown tag and a wrong type do not hold back the others
- **cB-Sigma enip, Logix structure as a Go type, by member** (go-ethernetip originator): one Multiple Service Packet; only the members named are written
- **cB-Sigma enip, Logix structure as a Go type, whole** (go-ethernetip originator): nested structures; written whole and read back by member
- **cB-Sigma enip, Logix structure as a Go type, whole** (go-ethernetip originator): the fixture's structure has a STRING member: 1756-PM020H (pages 33 and 37) does not allow access to it as a whole, and Bind refuses it
- **cB-Sigma enip, Logix structure read (UDT)** (reference originator): the adapter declares no client feature templates
- **cB-Sigma enip, Logix structure write (UDT)** (reference originator): the adapter declares no client feature templates
- **cB-Sigma enip, Logix tag as a Go type** (go-ethernetip originator): WithoutChangeCheck: the server has no object of class 0xAC
- **cB-Sigma enip, Logix tag list with structure and STRING tags** (reference originator): the adapter declares no client feature templates
- **cpppo, Class 1 I/O, exclusive owner, point-to-point** (go-ethernetip originator): cpppo's target has input-only connections only, and the fixture that it serves has no point for one
- **cpppo, Class 1 I/O, exclusive owner, point-to-point** (reference originator): cpppo's scanner opens input-only connections only
- **cpppo, Class 1 I/O, input only (heartbeat O->T)** (reference originator): cpppo's implicit scanner with its InputOnly profile
- **cpppo, Class 3 connected explicit messaging** (go-ethernetip originator): connected
- **cpppo, Logix Read Tag (atomic types)** (go-ethernetip originator): routed
- **cpppo, Logix Read Tag (atomic types)** (reference originator): through Unconnected_Send to slot 0
- **cpppo, Logix Read Tag Fragmented (1200 octets)** (go-ethernetip originator): connected
- **cpppo, Logix Read Tag Fragmented (1200 octets)** (go-ethernetip originator): routed
- **cpppo, Logix Read Tag Fragmented (1200 octets)** (reference originator): Read Tag Fragmented with byte offsets, continued by the adapter while the target answers 0x06
- **cpppo, Logix bit write (Read Modify Write Tag)** (go-ethernetip originator): cpppo has no service 0x4E: it answers SendRRData with encapsulation status 0x0008
- **cpppo, Logix several tags, one outcome each** (go-ethernetip originator): an unknown tag among them
- **cpppo, Logix structure read (UDT)** (go-ethernetip originator): the fixture that cpppo serves has no structures
- **cpppo, Logix tag as a Go type** (go-ethernetip originator): WithoutChangeCheck: cpppo's class 0xAC answers without the number of attributes
- **cpppo, Logix tag list (0x55)** (go-ethernetip originator): with the tags Assembly100 and Assembly150, which cpppo has for the assemblies of the fixture
- **eip-rs, Class 1 I/O, T->O multicast** (reference originator): the adapter has no io operation
- **eip-rs, Class 1 I/O, configuration data** (reference originator): the adapter has no io operation
- **eip-rs, Class 1 I/O, exclusive owner, point-to-point** (reference originator): the adapter has no io operation
- **eip-rs, Class 1 I/O, input only (heartbeat O->T)** (reference originator): the adapter has no io operation
- **eip-rs, Forward_Open refusal (connection size)** (reference originator): the adapter has no io operation
- **eip-rs, Identity object (identity operation)** (reference originator): the adapter has no identity operation
- **eip-rs, Large_Forward_Open** (reference originator): the adapter has no io operation
- **etherip, Class 1 I/O, T->O multicast** (reference originator): the adapter has no io operation
- **etherip, Class 1 I/O, configuration data** (reference originator): the adapter has no io operation
- **etherip, Class 1 I/O, exclusive owner, point-to-point** (reference originator): the adapter has no io operation
- **etherip, Class 1 I/O, input only (heartbeat O->T)** (reference originator): the adapter has no io operation
- **etherip, Class 3 connected explicit messaging** (reference originator): the adapter declares no client feature class3
- **etherip, Forward_Open refusal (connection size)** (reference originator): the adapter has no io operation
- **etherip, Large_Forward_Open** (reference originator): the adapter has no io operation
- **etherip, Logix BOOL array element write** (reference originator): the adapter declares no client feature readModifyWrite
- **etherip, Logix Read Tag (64-bit types)** (reference originator): reference limitation: etherip knows no LINT or LREAL (its type lookup fails)
- **etherip, Logix Read Tag Fragmented (1200 octets)** (reference originator): the adapter declares no client feature readTagFragmented
- **etherip, Logix STRING read and write** (reference originator): the adapter declares no client feature templates
- **etherip, Logix Write Tag Fragmented (1200 octets)** (reference originator): the adapter declares no client feature writeTagFragmented
- **etherip, Logix bit write (Read Modify Write Tag)** (reference originator): the adapter declares no client feature readModifyWrite
- **etherip, Logix nested structure read, whole** (reference originator): the adapter declares no client feature templates
- **etherip, Logix structure read (UDT)** (reference originator): the adapter declares no client feature templates
- **etherip, Logix structure write (UDT)** (reference originator): the adapter declares no client feature templates
- **etherip, Logix tag list (0x55)** (reference originator): the adapter has no tag-list operation
- **etherip, Logix tag list with structure and STRING tags** (reference originator): the adapter has no tag-list operation
- **etherip, Multiple Service Packet** (reference originator): the adapter has no multiple-get operation
- **etherip, Set_Attribute_Single (assembly)** (reference originator): the adapter has no set-attribute operation
- **gologix, Class 1 I/O, T->O multicast** (reference originator): the adapter has no io operation
- **gologix, Class 1 I/O, configuration data** (reference originator): the adapter has no io operation
- **gologix, Class 1 I/O, exclusive owner, point-to-point** (go-ethernetip originator): opened, closed and opened again with other data
- **gologix, Class 1 I/O, exclusive owner, point-to-point** (reference originator): the adapter has no io operation
- **gologix, Class 1 I/O, input only (heartbeat O->T)** (reference originator): the adapter has no io operation
- **gologix, Class 3 connected explicit messaging** (go-ethernetip originator): the server declares no getAttributeSingle
- **gologix, Forward_Open refusal (connection size)** (go-ethernetip originator): reference limitation: gologix does not check the sizes
- **gologix, Forward_Open refusal (connection size)** (reference originator): the adapter has no io operation
- **gologix, Get_Attribute_Single** (go-ethernetip originator): the server declares no getAttributeSingle
- **gologix, Identity object (identity operation)** (reference originator): the adapter has no identity operation
- **gologix, Large_Forward_Open** (go-ethernetip originator): reference limitation: gologix accepts it and produces no data
- **gologix, Large_Forward_Open** (reference originator): the adapter has no io operation
- **gologix, ListIdentity (UDP)** (go-ethernetip originator): the server declares no listIdentityUdp
- **gologix, ListIdentity (UDP)** (reference originator): the adapter declares no client feature listIdentityUdp
- **gologix, Logix BOOL array element write** (reference originator): the adapter declares no client feature readModifyWrite
- **gologix, Logix Read Tag Fragmented (1200 octets)** (go-ethernetip originator): the server declares no readTagFragmented
- **gologix, Logix Read Tag Fragmented (1200 octets)** (reference originator): the adapter declares no client feature readTagFragmented
- **gologix, Logix STRING read and write** (reference originator): the adapter declares no client feature templates
- **gologix, Logix Write Tag Fragmented (1200 octets)** (reference originator): the adapter declares no client feature writeTagFragmented
- **gologix, Logix bit write (Read Modify Write Tag)** (go-ethernetip originator): the server declares no readModifyWrite
- **gologix, Logix bit write (Read Modify Write Tag)** (reference originator): the adapter declares no client feature readModifyWrite
- **gologix, Logix nested structure read, whole** (reference originator): the adapter declares no client feature templates
- **gologix, Logix several tags, one outcome each** (go-ethernetip originator): over Class 3; without an unknown tag, on which gologix closes the connection
- **gologix, Logix structure read (UDT)** (reference originator): the adapter declares no client feature templates
- **gologix, Logix structure write (UDT)** (reference originator): the adapter declares no client feature templates
- **gologix, Logix tag as a Go type** (go-ethernetip originator): WithoutChangeCheck: the server has no object of class 0xAC
- **gologix, Logix tag list with structure and STRING tags** (reference originator): the adapter declares no client feature templates
- **gologix, Logix write without an answer: outcome unknown** (go-ethernetip originator): gologix closes the connection on the unknown tag beside it
- **gologix, Multiple Service Packet** (go-ethernetip originator): the server declares no multipleService
- **libplctag, Class 1 I/O, T->O multicast** (reference originator): the adapter has no io operation
- **libplctag, Class 1 I/O, configuration data** (reference originator): the adapter has no io operation
- **libplctag, Class 1 I/O, exclusive owner, point-to-point** (reference originator): the adapter has no io operation
- **libplctag, Class 1 I/O, input only (heartbeat O->T)** (reference originator): the adapter has no io operation
- **libplctag, Class 3 connected explicit messaging** (go-ethernetip originator): the server declares no getAttributeSingle
- **libplctag, Forward_Open refusal (connection size)** (reference originator): the adapter has no io operation
- **libplctag, Get_Attribute_Single** (go-ethernetip originator): the server declares no getAttributeSingle
- **libplctag, Get_Attributes_All (Identity)** (go-ethernetip originator): the server declares no getAttributesAll
- **libplctag, Large_Forward_Open** (reference originator): the adapter has no io operation
- **libplctag, ListIdentity (TCP)** (go-ethernetip originator): the server declares no listIdentityTcp
- **libplctag, ListIdentity (TCP)** (reference originator): the adapter has no list-identity operation
- **libplctag, ListIdentity (UDP)** (go-ethernetip originator): the server declares no listIdentityUdp
- **libplctag, ListIdentity (UDP)** (reference originator): the adapter has no list-identity operation
- **libplctag, Logix BOOL array element write** (reference originator): reference limitation: libplctag sends Bits[37] as element 37 of the DWORD array; its own form is Bits[1].5
- **libplctag, Logix STRING read and write** (reference originator): the adapter declares no client feature templates
- **libplctag, Logix Write Tag Fragmented (1200 octets)** (reference originator): the adapter declares no client feature writeTagFragmented
- **libplctag, Logix nested structure read, whole** (reference originator): the adapter declares no client feature templates
- **libplctag, Logix several tags, one outcome each** (go-ethernetip originator): an unknown tag among them
- **libplctag, Logix structure read (UDT)** (reference originator): the adapter declares no client feature templates
- **libplctag, Logix structure write (UDT)** (reference originator): the adapter declares no client feature templates
- **libplctag, Logix tag as a Go type** (go-ethernetip originator): WithoutChangeCheck: the server has no object of class 0xAC
- **libplctag, Logix tag list with structure and STRING tags** (reference originator): the adapter declares no client feature templates
- **libplctag, Logix write to a tag of unknown access: refused before it is sent** (go-ethernetip originator): ab_server answers 0x14 for the external access; written WithoutAccessCheck
- **libplctag, Multiple Service Packet** (go-ethernetip originator): the server declares no getAttributeSingle
- **libplctag, Multiple Service Packet** (reference originator): the adapter has no multiple-get operation
- **loki-os go-ethernet-ip, Class 1 I/O, T->O multicast** (reference originator): the adapter has no io operation
- **loki-os go-ethernet-ip, Class 1 I/O, configuration data** (reference originator): the adapter has no io operation
- **loki-os go-ethernet-ip, Class 1 I/O, exclusive owner, point-to-point** (reference originator): the adapter has no io operation
- **loki-os go-ethernet-ip, Class 1 I/O, input only (heartbeat O->T)** (reference originator): the adapter has no io operation
- **loki-os go-ethernet-ip, Forward_Open refusal (connection size)** (reference originator): the adapter has no io operation
- **loki-os go-ethernet-ip, Identity object (identity operation)** (reference originator): the adapter has no identity operation
- **loki-os go-ethernet-ip, Large_Forward_Open** (reference originator): the adapter has no io operation
- **loki-os go-ethernet-ip, ListIdentity (UDP)** (reference originator): the adapter declares no client feature listIdentityUdp
- **loki-os go-ethernet-ip, Logix BOOL array element write** (reference originator): the adapter has no write-tag operation
- **loki-os go-ethernet-ip, Logix Read Tag Fragmented (1200 octets)** (reference originator): the adapter declares no client feature readTagFragmented
- **loki-os go-ethernet-ip, Logix STRING read and write** (reference originator): the adapter has no write-tag operation
- **loki-os go-ethernet-ip, Logix Write Tag Fragmented (1200 octets)** (reference originator): the adapter has no write-tag operation
- **loki-os go-ethernet-ip, Logix Write Tag** (reference originator): the adapter has no write-tag operation
- **loki-os go-ethernet-ip, Logix bit write (Read Modify Write Tag)** (reference originator): the adapter has no write-tag operation
- **loki-os go-ethernet-ip, Logix nested structure read, whole** (reference originator): the adapter declares no client feature templates
- **loki-os go-ethernet-ip, Logix program tag write** (reference originator): the adapter has no write-tag operation
- **loki-os go-ethernet-ip, Logix read-only tag: write refused** (reference originator): the adapter has no write-tag operation
- **loki-os go-ethernet-ip, Logix structure read (UDT)** (reference originator): the adapter declares no client feature templates
- **loki-os go-ethernet-ip, Logix structure write (UDT)** (reference originator): the adapter has no write-tag operation
- **loki-os go-ethernet-ip, Logix tag list with structure and STRING tags** (reference originator): the adapter declares no client feature templates
- **node-ethernet-ip, Class 1 I/O, T->O multicast** (reference originator): the adapter has no io operation
- **node-ethernet-ip, Class 1 I/O, configuration data** (reference originator): the adapter has no io operation
- **node-ethernet-ip, Class 1 I/O, exclusive owner, point-to-point** (reference originator): the adapter has no io operation
- **node-ethernet-ip, Class 1 I/O, input only (heartbeat O->T)** (reference originator): the adapter has no io operation
- **node-ethernet-ip, Forward_Open refusal (connection size)** (reference originator): the adapter has no io operation
- **node-ethernet-ip, Large_Forward_Open** (reference originator): the adapter has no io operation
- **node-ethernet-ip, Logix BOOL array element write** (reference originator): reference limitation: node-ethernet-ip sends Bits[37] as element 37 of the DWORD array
- **node-ethernet-ip, Logix Read Tag Fragmented (1200 octets)** (reference originator): the adapter declares no client feature readTagFragmented
- **node-ethernet-ip, Logix Write Tag Fragmented (1200 octets)** (reference originator): the adapter declares no client feature writeTagFragmented
- **pycomm3, Class 1 I/O, exclusive owner, point-to-point** (reference originator): pycomm3 has no implicit messaging
- **pycomm3, ListIdentity (UDP)** (reference originator): pycomm3 discover() to the adapter's address
- **pycomm3, Logix BOOL array element write** (reference originator): pycomm3 writes Bits[N] with Read Modify Write on the DWORD holding it
- **pycomm3, Logix Write Tag Fragmented (1200 octets)** (reference originator): pycomm3 splits a write larger than its connection size into Write Tag Fragmented (0x53)
- **pycomm3, Logix Write Tag** (reference originator): pycomm3 1.2.16 repeats the request in the message; the emulation ignores the extra octets, as Logix does
- **pycomm3, Logix bit write (Read Modify Write Tag)** (reference originator): pycomm3 writes Flags.N with service 0x4E
- **pycomm3, Logix structure read (UDT)** (reference originator): BOOL members in a hidden host SINT, an INT array and a nested STRING
- **pycomm3, Logix structure write (UDT)** (reference originator): a whole structure, then one member
- **pycomm3, Logix tag list (0x55) and LogixDriver open** (reference originator): pycomm3 uploads the tag list on open: Unconnected_Send, Large_Forward_Open, program name, 0x55 with continuation
- **pycomm3, Logix tag list with structure and STRING tags** (reference originator): pycomm3 uploads the Motor template (Get_Attribute_List and Read Template on class 0x6C) on open
- **pycomm3, Unconnected_Send routing (backplane slot 0)** (reference originator): pycomm3 get_module_info(0)
- **pylogix, Class 1 I/O, T->O multicast** (reference originator): the adapter has no io operation
- **pylogix, Class 1 I/O, configuration data** (reference originator): the adapter has no io operation
- **pylogix, Class 1 I/O, exclusive owner, point-to-point** (reference originator): the adapter has no io operation
- **pylogix, Class 1 I/O, input only (heartbeat O->T)** (reference originator): the adapter has no io operation
- **pylogix, Class 3 connected explicit messaging** (reference originator): the adapter declares no client feature class3
- **pylogix, Forward_Open refusal (connection size)** (reference originator): the adapter has no io operation
- **pylogix, Large_Forward_Open** (reference originator): the adapter has no io operation
- **pylogix, ListIdentity (TCP)** (reference originator): the adapter declares no client feature listIdentityTcp
- **pylogix, Logix STRING read and write** (reference originator): the adapter declares no client feature templates
- **pylogix, Logix Write Tag Fragmented (1200 octets)** (reference originator): the adapter declares no client feature writeTagFragmented
- **pylogix, Logix nested structure read, whole** (reference originator): the adapter declares no client feature templates
- **pylogix, Logix structure read (UDT)** (reference originator): the adapter declares no client feature templates
- **pylogix, Logix structure write (UDT)** (reference originator): the adapter declares no client feature templates
- **pylogix, Logix tag list with structure and STRING tags** (reference originator): the adapter declares no client feature templates
- **pylogix, Multiple Service Packet** (reference originator): the adapter has no multiple-get operation

Images:

- OpENer: `{"adapter":"opener","adapterVersion":"v0.11.0","upstream":"OpENer","upstreamVersion":"2.3-592","upstreamRevision":"fb90c9918081c184b1876ce0c893168cf8b5653c","contract":"1.1"}`, image `ghcr.io/otfabric/ethernetip-interop-opener@sha256:390371773a2db40b0c4868c285b46cc738ac8b7586c865bdd2a3de9eb728bf39`
- EIPScanner: `{"adapter":"eipscanner","adapterVersion":"v0.11.0","upstream":"EIPScanner","upstreamVersion":"1.3.0-33","upstreamRevision":"12c89a57ec2e7449efb1348be52af10be9ef9701","contract":"1.1"}`, image `ghcr.io/otfabric/ethernetip-interop-eipscanner@sha256:025db0fde478d50db0994a05575b54055a1e2a624ae771e0089c4e5d287b3317`
- pycomm3: `{"adapter": "pycomm3", "adapterVersion": "v0.11.0", "contract": "1.1", "upstream": "pycomm3", "upstreamRevision": "36aeb19b5cb47495df9fd1caa38ce9d2f6d12ea3", "upstreamVersion": "1.2.16"}`, image `ghcr.io/otfabric/ethernetip-interop-pycomm3@sha256:6ce41f9aa299dd348698d877affef158bda721b1148b3a58e09fff5db5422f77`
- cpppo: `{"adapter": "cpppo", "adapterVersion": "v0.11.0", "contract": "1.1", "upstream": "cpppo", "upstreamRevision": "88b20c22c9fed40cc19ef8e8d88534906348f06a", "upstreamVersion": "6.1.0"}`, image `ghcr.io/otfabric/ethernetip-interop-cpppo@sha256:bb84d719041ff1982cc608d6e9a3b964f9baef2a3033c109f020ef5f0a9f11fd`
- libplctag: `{"adapter":"libplctag","adapterVersion":"v0.11.0","upstream":"libplctag","upstreamVersion":"2.7.3","upstreamRevision":"1db46c3f3763d9711104dc09f005d0687f0ad2ab","contract":"1.1"}`, image `ghcr.io/otfabric/ethernetip-interop-libplctag@sha256:491cf5d9c86a4187c26eca2914f0191d4e3bd5a12b3e987108d2d4d45126802c`
- gologix: `{"adapter":"gologix","adapterVersion":"v0.11.0","contract":"1.1","upstream":"gologix","upstreamRevision":"fc570de82b8ddae351ca0405342ddc33ae98c09f","upstreamVersion":"0.46.0-beta"}`, image `ghcr.io/otfabric/ethernetip-interop-gologix@sha256:e25f54e901db8efb916a89dfc5ad7b49d70af978820c87b8b037884053a4b8b1`
- pylogix: `{"adapter": "pylogix", "adapterVersion": "v0.11.0", "contract": "1.1", "upstream": "pylogix", "upstreamRevision": "7c0eb33d297a231eee947f7a4b8fc3096469ce49", "upstreamVersion": "1.1.8"}`, image `ghcr.io/otfabric/ethernetip-interop-pylogix@sha256:c2a7a5338a8d9e7187e1837212668a5b9531ca43c15e094a9fccd49e2e139bce`
- etherip: `{"adapter":"etherip","adapterVersion":"v0.11.0","upstream":"etherip","upstreamVersion":"1.0-67","upstreamRevision":"ce0688ae51be5652ec200fbe389667b36a638323","contract":"1.1"}`, image `ghcr.io/otfabric/ethernetip-interop-etherip@sha256:adabf3c3439aaecfc33cd335ffc20c59fe0f82a1378331f5e0ba42b3fb50d013`
- eip-rs: `{"adapter":"eiprs","adapterVersion":"v0.11.0","contract":"1.1","upstream":"rseip","upstreamRevision":"16e2236afb65acc9c82ebdcfbdcbba72e93b3887","upstreamVersion":"0.3.1-2"}`, image `ghcr.io/otfabric/ethernetip-interop-eiprs@sha256:1b2c90beb1f74b2f62acc3c6d1f39f1502183e4d1d02d5e63c77345670dcd74a`
- node-ethernet-ip: `{"adapter":"nodeeip","adapterVersion":"v0.11.0","upstream":"node-ethernet-ip","upstreamVersion":"2.0.0","upstreamRevision":"4743b077abd3cc8826d511acde8f890372826e16","contract":"1.1"}`, image `ghcr.io/otfabric/ethernetip-interop-nodeeip@sha256:6e0db95a8db62857db8f3b9f0743aabe788da4bcfdc6fc9af09ce5af9cd5bb61`
- EEIP.NET: `{"adapter":"eeip","adapterVersion":"v0.11.0","upstream":"EEIP.NET","upstreamVersion":"1.6.0","upstreamRevision":"58b91a0c8e30227b1b97a637635d147a2a9655dc","contract":"1.1"}`, image `ghcr.io/otfabric/ethernetip-interop-eeip@sha256:a82ed38b31be9cf4adc1f6e2592924c6f3106d10a73cbf90b3b2dfa505ca5ff0`
- loki-os go-ethernet-ip: `{"adapter":"lokieip","adapterVersion":"v0.11.0","contract":"1.1","upstream":"go-ethernet-ip","upstreamRevision":"535f79752f63a4122c37c7f0f9b95ece01a8f7b4","upstreamVersion":"0.0.0-20221229063210-535f797"}`, image `ghcr.io/otfabric/ethernetip-interop-lokieip@sha256:fe3f5123693e3f12cbc866f50b3f5411cca25aa6390e48eeed755efdd1565730`
- cB-Sigma enip: `{"adapter":"cbsigma","adapterVersion":"v0.11.0","contract":"1.1","upstream":"cB-Sigma/enip","upstreamRevision":"49d9fb246a82c8d3cd2d54e31a93b9b12ed642ef","upstreamVersion":"0.2.1"}`, image `ghcr.io/otfabric/ethernetip-interop-cbsigma@sha256:543480171397feaa92d729cea2628fc52c91be5a7455256856b93878146b2838`
<!-- interop-matrix:end -->

## EtherNet/IP over TLS

None of the references implements EtherNet/IP over TLS: OpENer's CIP
Security work is on unmerged branches (`CIPSecurity`,
`CIPSecurity_develop`, last commit 2023-12-12) that add the objects and no
TLS transport, and the others have no TLS at all. `interop/tlspeers`
(build tag `interop`, run by the interop workflow with
`ETHERNETIP_REQUIRE_TLS_PEERS=1`) tests what it combines instead, each
against an independent implementation, for TLS 1.2 and TLS 1.3, with
certificates on both sides:

| Test | Independent implementation | What it shows |
|---|---|---|
| `TestOpenSSLClient` | OpenSSL `s_client` (TLS client, with a client certificate) | the library's server completes the handshake with OpenSSL, sees the client's certificate as verified (`Peer.Verified`), and answers RegisterSession, ListIdentity, SendRRData (Get_Attribute_Single) and UnRegisterSession built independently of the client |
| `TestOpenSSLServer` | OpenSSL `s_server` (TLS server requiring a client certificate) | the library's client completes the handshake with OpenSSL, sees its certificate as verified (`Client.TLS`), registers a session, reads an attribute and unregisters through it; an OpenSSL server it does not trust fails the handshake with `client.EventHandshakeFailed` |
| `TestWiresharkDissects` | Wireshark's dissector (tshark), which takes TCP 2221 as TLS and TLS on 2221 as EtherNet/IP | given the session keys, it decrypts a session of the library's client with its server and decodes every packet as EtherNet/IP and CIP, none malformed: RegisterSession, ListIdentity, SendRRData, a Class 3 Forward_Open, SendUnitData, Forward_Close, UnRegisterSession; without the keys it decodes none |

Measured with OpenSSL 4.1.0 and tshark 4.6.10 (macOS arm64); CI uses the
OpenSSL and tshark of Ubuntu 24.04. This is evidence of the TLS layer and
of the framing a CIP Security dissector expects, not of interoperation with
a CIP Security device: no such device or stack is available to the
project.

## Known deviations of the references

Recorded in [docs/research/STACKS.md](docs/research/STACKS.md), with how
each is handled:

- OpENer: no Multiple Service Packet, no Unconnected_Send; a first Class 3
  request with sequence 0 is taken for a repeat (the client starts at 1);
  the first datagram of an I/O connection must not have sequence count 0
  (the producer starts at 1).
- EIPScanner: no Class 3, no multicast; sends O->T from an ephemeral port
  (the server checks only the address); packs 16-bit logical segments.
- pycomm3: sends each Write Tag twice in one message (the emulation ignores
  the extra octets, as Logix does, also for BOOL members); appends route
  bytes to unrouted generic messages; sends an 8-octet AND mask in
  Read-Modify-Write whatever the size (the extra octets are ignored);
  reads a template member type other than plain BOOL (0x00C1) for a BOOL
  member as a template ID (the emulation sends plain BOOL, as Logix); and
  addresses BOOL arrays by DWORD, expecting the tag list to report them as
  DWORD arrays (the emulation does, as Logix).
- OpENer: refuses configuration data of the wrong size with 0x0129, and a
  listen-only connection whose path lacks the configuration point with
  0x012F; when a listen-only connection is closed before its owner, OpENer
  stops the shared multicast production and drops the owner (whose
  Forward_Close then finds no connection, 0x0107). The interop case closes
  the owner first; against the library's target the owner keeps running
  (e2e).
- cpppo: closes the session on unknown tags instead of answering an error;
  leaves the continuation of fragmented reads to its caller; reports
  0.0.0.0 in ListIdentity without configuration; answers SendUnitData with
  the O->T connection ID (the client accepts either ID).
- libplctag 2.7.3: sends a BOOL array element as element N of the DWORD array
  (its own form is `Bits[1].5`). Its ab_server has no ListIdentity and no
  attributes (since 2.7.3 it serves a tag list, 0x55), and refuses a RegisterSession with a non-zero
  sender context.
- gologix: its client always connects (Large_Forward_Open); its server
  answers ListServices with the wrong command, malformed
  Get_Attribute_Single replies and a tag list without the requested
  attributes, and does not limit replies to the connection size.
- pylogix: reads the undocumented Template attribute 3 and loops on a
  template read that returns no data (the emulation refuses a read past the
  end); ListIdentity by broadcast only.
- etherip: no LINT or LREAL; decodes the identity's product code by summing
  its octets; no fragmented services.
- node-ethernet-ip: no Unconnected_Send; writes a whole structure with the
  template instance ID instead of the structure handle (refused 0x2107);
  BOOL array elements as element N.
- EEIP.NET: no ListIdentity over TCP or Class 3; always sends a
  configuration segment and a T->O socket address item.
- go-ethernet-ip (loki-os): no UDP, no timeouts of its own; does not check
  the status of RegisterSession, Forward_Open or a write; writes a tag only
  whole (scalar tags only); no fragmented services.
- cB-Sigma's enip (v0.2.1): its scanner sends no Forward_Close for an I/O
  connection, so the Class 1 case with its originator is recorded N/A;
  fixed upstream after v0.2.1
  ([cB-Sigma/enip#9](https://github.com/cB-Sigma/enip/issues/9)). The
  differences of its target in v0.2.0 (fixed identity revision, listen
  address as socket address, 8-bit segments only for the Message Router and
  Connection Manager, case-sensitive tag names, an empty Unconnected_Send
  route refused, Class 1 Forward_Close answered 0x0107, an inactivity timer
  reset only by a new O->T CIP sequence count) are fixed in v0.2.1
  ([cB-Sigma/enip#1–#8](https://github.com/cB-Sigma/enip/issues)).

All are recorded, with what the adapters do about them, in
[ethernetip-interop's CAPABILITIES.md](https://github.com/otfabric/ethernetip-interop/blob/main/docs/CAPABILITIES.md).
