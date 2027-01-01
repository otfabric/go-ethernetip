# Implementation progress

Durable state of the EtherNet/IP work across go-ethernetip,
ethernetip-interop and ethernetipctl. Updated at every milestone.

Closed on 2026-12-30: M1 of the roadmap for Rockwell Logix engineering workflows
([docs/ROADMAP.md](docs/ROADMAP.md)), whose baseline is
[docs/GAP-ANALYSIS.md](docs/GAP-ANALYSIS.md). Versions, commits and results:
[acceptance](docs/ROADMAP.md#acceptance-of-m1). Closed on 2026-12-31: M2, a
project from an L5X file, after
[ADR 0002](docs/adr/0002-l5x-project-model.md);
[acceptance](docs/ROADMAP.md#acceptance-of-m2). Closed the same day: M3, a
simulated controller from a project, and its image;
[acceptance](docs/ROADMAP.md#acceptance-of-m3). And M4, snapshots of chosen
tags and a watch, both only reading;
[acceptance](docs/ROADMAP.md#acceptance-of-m4). Closed on 2027-01-01: M5, the
corrections of four reviews and the changes before the API is frozen;
[acceptance](docs/ROADMAP.md#acceptance-of-m5). Outstanding: a comparison
with a [physical controller](docs/ROADMAP.md#outstanding-a-physical-controller).

The table under Status ends on 2026-12-11. The releases since then are
in [RELEASE.md](RELEASE.md) and in the release notes of ethernetip-interop
and ethernetipctl; on 2027-01-01 they are go-ethernetip v0.27.0,
ethernetipctl v0.19.0 and ethernetip-interop v0.11.0.

## Decisions

- Conventions: see [docs/ENGINEERING_ASSESSMENT.md](docs/ENGINEERING_ASSESSMENT.md).
- Research of the four reference stacks: [docs/research/STACKS.md](docs/research/STACKS.md).
- ODVA specifications are not available to this project (sold by
  subscription); codes come from public implementations, recorded per entry
  in `cip/catalog.json` and CATALOG.md.
- CIP Security is not supported: EtherNet/IP over TLS (TCP 2221) is
  implemented with `crypto/tls` (TLS support only); DTLS (UDP 2221), the
  security objects (0x5D, 0x5E, 0x5F) and the CIP Security profile are not
  (no DTLS in the standard library, Volume 8 not available, no reference
  peer). Secure-only and mixed operation: SECURITY.md.
- Server tolerance: accepts 8/16/32-bit logical segments (and pycomm3's
  format-3 32-bit), any source port for O->T datagrams, replies to
  SendUnitData with the T->O ID.

## Status

| Release | Date | Where |
|---|---|---|
| ethernetip-interop v0.9.3 (same upstream pins as v0.8.2; golang 1.27.5 for the Go adapters, GO-2026-7038) | 2026-12-11 | https://github.com/otfabric/ethernetip-interop/releases/tag/v0.9.3 |
| ethernetip-interop v0.8.2 (cB-Sigma's enip v0.2.1, fixing cB-Sigma/enip#1–#8; OpENer 2.3-592, pylogix 1.1.7; new base images) | 2026-11-13 | https://github.com/otfabric/ethernetip-interop/releases/tag/v0.8.2 |
| ethernetipctl v0.5.2 (on go-ethernetip v0.5.2: configuration instance 0 named in the Class 1 path) | 2026-11-07 | https://github.com/otfabric/ethernetipctl/releases/tag/v0.5.2 |
| Own image `ethernetip-interop-otfabric:v0.5.2` (Own stack run, self-tests of ethernetip-interop v0.8.1 green) | 2026-11-07 | https://github.com/otfabric/ethernetip-interop/actions/runs/42337289885 |
| go-ethernetip v0.5.2 (interop pinned to ethernetip-interop v0.8.1: thirteen references, + cB-Sigma's enip) | 2026-11-06 | https://github.com/otfabric/go-ethernetip/releases/tag/v0.5.2 |
| ethernetip-interop v0.8.1 (own-image waivers; documentation) | 2026-11-06 | https://github.com/otfabric/ethernetip-interop/releases/tag/v0.8.1 |
| go-ethernetip v0.5.1 (the scanner names the configuration instance in the Class 1 path) | 2026-11-06 | https://github.com/otfabric/go-ethernetip/releases/tag/v0.5.1 |
| ethernetip-interop v0.8.0 (13 images: + cB-Sigma's enip, reported upstream as cB-Sigma/enip#1–#8) | 2026-11-06 | https://github.com/otfabric/ethernetip-interop/releases/tag/v0.8.0 |
| ethernetip-interop v0.7.0 (own image `ethernetip-interop-otfabric`, harness layout) | 2026-11-06 | https://github.com/otfabric/ethernetip-interop/releases/tag/v0.7.0 |
| go-ethernetip v0.5.0 (REAL range, `logix.Uints`, EDS control characters) | 2026-11-05 | https://github.com/otfabric/go-ethernetip/releases/tag/v0.5.0 |
| ethernetipctl v0.5.0, v0.5.1 (SAST hardening; on go-ethernetip v0.5.0) | 2026-11-05 | https://github.com/otfabric/ethernetipctl/releases |
| go-ethernetip v0.4.0 (SAST hardening) | 2026-11-05 | https://github.com/otfabric/go-ethernetip/releases/tag/v0.4.0 |
| ethernetip-interop v0.6.0, v0.6.1 (`results.json` interop-result-v1; policy 1.2) | 2026-10-31, 2026-11-01 | https://github.com/otfabric/ethernetip-interop/releases |
| go-ethernetip v0.3.3, v0.3.4 (a request after a lost session) | 2026-10-30, 2026-10-31 | https://github.com/otfabric/go-ethernetip/releases |
| ethernetipctl v0.3.0–v0.4.1 | 2026-10-30, 2026-10-31 | https://github.com/otfabric/ethernetipctl/releases |
| go-ethernetip v0.3.0 (seven more references; template size, connection size, Multiple Service fixes) | 2026-10-26 | https://github.com/otfabric/go-ethernetip/releases/tag/v0.3.0 |
| go-ethernetip v0.3.2 (interop pinned to ethernetip-interop v0.5.0) | 2026-10-27 | https://github.com/otfabric/go-ethernetip/releases/tag/v0.3.2 |
| ethernetip-interop v0.5.0 (weekly upstream candidates check; OpENer 2.3-591) | 2026-10-26 | https://github.com/otfabric/ethernetip-interop/releases/tag/v0.5.0 |
| ethernetip-interop v0.4.0 (12 multi-arch images: + go-ethernetip (loki-os)) | 2026-10-26 | https://github.com/otfabric/ethernetip-interop/releases/tag/v0.4.0 |
| ethernetip-interop v0.3.0 (11 multi-arch images: + libplctag, gologix, pylogix, etherip, eip-rs, node-ethernet-ip, EEIP.NET) | 2026-10-26 | https://github.com/otfabric/ethernetip-interop/releases/tag/v0.3.0 |
| go-ethernetip v0.2.1 (fix: ListIdentity over UDP could be off) | 2026-10-26 | https://github.com/otfabric/go-ethernetip/releases/tag/v0.2.1 |
| go-ethernetip v0.2.0 | 2026-10-26 | https://github.com/otfabric/go-ethernetip/releases/tag/v0.2.0 |
| ethernetip-interop v0.2.0 (4 multi-arch images, public on GHCR) | 2026-10-26 | https://github.com/otfabric/ethernetip-interop/releases/tag/v0.2.0 |
| ethernetipctl v0.2.0 (7 binaries, checksums), on go-ethernetip v0.2.0 | 2026-10-26 | https://github.com/otfabric/ethernetipctl/releases/tag/v0.2.0 |
| go-ethernetip, ethernetip-interop, ethernetipctl v0.1.0 | 2026-10-26 | the v0.1.0 tags of each repository |

GitHub CI green on the merged commits: go-ethernetip on Linux, macOS and
Windows (amd64 and arm64; race detector everywhere but Windows arm64), Go
1.26-1.27, 90% coverage gate (98.6%), lint, fuzz, chaos (with the chaos
monkey) and stress; interop on amd64 and arm64 against the pinned
ethernetip-interop v0.11.0 images (thirteen references): 294 pass, 0 fail, 176 N/A,
4 skipped (the structures and engineering fixtures have no Counter or Samples)
([matrix](INTEROPERABILITY.md#interop-matrix)). ethernetip-interop native
amd64/arm64 build, smoke and self-test (52 pass, 0 fail). ethernetipctl
reusable CI and 32-bit typecheck.

v0.2.0 in short: listen-only connections next to their owner,
configuration data, Logix bit writes, structures and STRING verified
against the references, and the defects they found fixed (see
[RELEASE.md](RELEASE.md)); e2e for Class 0, TLS, discovery and a shared
scanner endpoint; a seeded chaos monkey; the README comparison with the
four reference stacks; ethernetipctl's docs/examples.md generated from
real runs.

## Open issues (owner decisions)

These wait for a decision of the project owner; nothing is in progress.

1. **CIP Security beyond TLS.** Today: EtherNet/IP over TLS (TCP 2221)
   for explicit messaging, with `crypto/tls`. Not implemented: DTLS for
   Class 0/1 I/O (UDP 2221) and the CIP Security (0x5D), EtherNet/IP
   Security (0x5E) and Certificate Management (0x5F) objects. Needs two
   decisions:
   - **ODVA Volume 8** (CIP Security), sold by subscription: buy it and use
     it as the source, or keep building only from public information. The
     objects' attributes, services and state machines are defined there.
   - **A DTLS dependency**: decided in principle (2026-11-30) —
     `github.com/pion/dtls/v4` in an isolated adapter module, restricted
     to the CIP Security profile, recorded in
     [ADR 0001](docs/adr/0001-dtls-adapter-module.md) (proposed). The
     implementation waits for Volume 8: how a Forward_Open selects DTLS
     and how I/O is framed in it are not public.
   - Also open: no reference implementation among the interop stacks
     supports CIP Security, so a peer for interop tests would have to be
     found (a commercial device, or a stack added to ethernetip-interop).
2. **Hardware validation** (outstanding,
   [roadmap](docs/ROADMAP.md#outstanding-a-physical-controller)): a run against a real ControlLogix
   or CompactLogix and a commercial adapter, to check behaviour that only
   the ODVA specifications define and no reference exercises.

## Next actions

M1 to M5 of [docs/ROADMAP.md](docs/ROADMAP.md) are closed. A hardening
round runs before the API freeze of v1.0.0. See also [Open issues](#open-issues-owner-decisions).
