# Standards, licensing and provenance

## The specifications

EtherNet/IP and CIP are specified by ODVA in The CIP Networks Library:
Volume 1 (CIP), Volume 2 (EtherNet/IP adaptation), Volume 8 (CIP
Security), and others. As of 2026 ODVA sells them by annual subscription
under its Terms of Usage; editions current in April 2026 were Volume 1
v3.40 and Volume 2 v1.36. **This project has no access to them** and does
not reproduce them.

The implementation is built from:

- the behaviour of independent open-source implementations: OpENer
  (adapted BSD), EIPScanner (MIT), pycomm3 (MIT), cpppo (GPL-3.0, used only
  in its own container for testing), studied as references, with no code
  copied;
- public documents: Rockwell Automation's *Logix 5000 Controllers Data
  Access* (1756-PM020) for the Logix services, IANA's port registry (44818,
  2222, 2221), vendor documentation of CIP Security ports, ODVA's public
  *Specification Mandatory Change List* (PUB00317) for what Volume 8
  changed;
- for L5X files, exports of Studio 5000 in public repositories and what is
  known of 1756-RM014, which was not read as a whole
  ([ADR 0002](adr/0002-l5x-project-model.md));
- the codes recorded per entry in [CATALOG.md](../CATALOG.md): every entry
  names its source (OpENer, pycomm3, eds_pie, 1756-PM020, or the value
  tables of Wireshark's CIP dissector, `packet-cip.c`, cited for the general
  and Connection Manager extended status names, no code used), and
  `make generate` refuses an entry without one.

Wireshark serves as a second, independent decoder: the counts and fields of
the recordings are compared with what `tshark` prints
([testdata/captures](../testdata/captures/README.md)). It is not a
specification. It is under the GPL, so no code, table or text of it is
copied, the capture files of its repository are not committed, and a code that only its
dissectors name is listed as a gap
([GAP-ANALYSIS.md](GAP-ANALYSIS.md#7-what-wireshark-dissects-and-the-library-does-not))
and not added to the catalog.

Where public information is missing, the library follows what the
references accept and says so (the notes of
[INTEROPERABILITY.md](../INTEROPERABILITY.md) and
[research/STACKS.md](research/STACKS.md)). Behaviour that only the
specification defines and no reference exercises is not invented: such
features are listed as not implemented.

## ODVA licensing and conformance

- A product that implements EtherNet/IP needs an ODVA vendor ID and must
  comply with the ODVA Terms of Usage; OpENer's licence states the same.
  The library's default vendor ID 0xFFFF marks an unregistered originator;
  set your own (`client.WithOriginator`, `server.WithIdentity`).
- Conformance requires ODVA's conformance test at an ODVA test service
  provider. **go-ethernetip is not conformance tested and makes no
  conformance or certification claim.** The interop results show behaviour
  against thirteen independent implementations, in the directions each
  supports ([INTEROPERABILITY.md](../INTEROPERABILITY.md)), nothing more.
- EtherNet/IP, CIP and CIP Security are trademarks of ODVA.

These are unresolved obligations for whoever ships a product built on the
library; they do not restrict the use of this MIT-licensed code.

## CIP Security

Public sources (IANA, ODVA's published overview of CIP Security phase 1,
vendor documentation) establish: EtherNet/IP over TLS on TCP 2221 for
explicit messaging, DTLS on UDP 2221 for I/O, and the objects CIP Security
(0x5D), EtherNet/IP Security (0x5E) and Certificate Management (0x5F), with
Authority (0x60), Password Authenticator (0x61), Certificate Authenticator
(0x62) and Ingress Egress (0x63) in later phases.

The IANA registry names both: `ethernet-ip-s`, 2221/tcp "EtherNet/IP over
TLS" and 2221/udp "EtherNet/IP over DTLS" (ODVA, registered 2015-05-28).
Wireshark (4.6.10) dissects the same way: TCP 2221 as TLS and TLS on 2221
as EtherNet/IP (`tls.port 2221 enip`), UDP 2221 as DTLS and DTLS on 2221
as EtherNet/IP (`dtls.port 2221 enip`); EtherNet/IP over TLS is therefore
the encapsulation protocol unchanged inside a TLS stream, which is what the
library sends and what `interop/tlspeers` checks against the dissector.

ODVA's public [*Specification Mandatory Change
List*](https://www.odva.org/wp-content/uploads/2026/04/PUB00317_ODVA-specification-mandatory-change-list_R23_rev3.pdf)
(PUB00317 R23 rev3, updated 2 April 2026; a summary of changes, not the
specification; its effective date is when conformance testing enforces a
change) names further Volume 8 requirements. The library follows none of
them; they are recorded here so that no reader takes TLS support for CIP
Security:

- Volume 8 edition 1.20 (published November 2025, effective May 2027):
  opening a non-secure Class 0/1 connection on UDP 2222 with a
  Forward_Open sent over TLS on TCP 2221 is deprecated, and new devices
  may not offer it. The library's server accepts such a Forward_Open, and
  its scanner sends one, unless the application refuses it
  ([SECURITY.md](../SECURITY.md#secure-only-operation)).
- Volume 8 edition 1.21 (published and effective April 2026): EtherNet/IP
  over TLS and DTLS use TLS 1.2 and DTLS 1.2 only. The library uses
  `crypto/tls` as configured, which negotiates TLS 1.3 unless `MaxVersion`
  is TLS 1.2.
- Volume 8 editions 1.13 to 1.18: required and recommended cipher suites
  (Tables 3-5.4 and 3-5.5, not public), pre-shared-key suites for the
  resource-constrained profile, Encrypt-then-MAC (RFC 7366) with AES-CBC
  suites, DTLS timeouts that cannot be disabled, the pull model of
  configuration. `crypto/tls` has no pre-shared keys; the library checks
  no suite list.

Implemented, and only this: EtherNet/IP over TLS for explicit messaging
(`client.WithTLS`, `server.WithTLS`), with the security of `crypto/tls`;
with it the server serves nothing on UDP 2221, whose registration is DTLS.
That is TLS support. Enabling it does not turn off plain EtherNet/IP on
44818 or cleartext I/O on 2222; secure-only and mixed operation are the
application's choice ([SECURITY.md](../SECURITY.md#tls-support-is-not-cip-security)).
Not implemented:

- DTLS for Class 0/1 I/O: the Go standard library has none and the module
  has no dependencies; how a Forward_Open over TLS selects DTLS, and how
  the I/O datagrams are carried in it, is Volume 8's and not public.
- The security objects and their configuration model (Begin_Config,
  End_Config, Kick_Timer, the pull model, certificate signing requests):
  Volume 8 is not available. The attribute lists of OpENer's unmerged
  `CIPSecurity_develop` branch (2023, marked with TODOs) and of Wireshark's
  dissector are the only public descriptions found; they give attribute
  numbers and types, not the behaviour a configuration tool expects, and
  no peer exists to test against.

The class codes are in the catalog so that the objects can be added as
`server.Object`s later without changes elsewhere.
