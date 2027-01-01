# Architecture decision records

One file per decision that is hard to reverse, numbered in order. A record
is not edited after it is accepted, except to set its status or add a
dated "Amended:" line; a later record supersedes it instead. Format:
Status, Date, Context, Decision, Consequences, Alternatives
(otfabric/engineering `standards/architecture.md`).

| ADR | Title | Status |
|---|---|---|
| [0001](0001-dtls-adapter-module.md) | DTLS for CIP Security I/O: github.com/pion/dtls/v4 in an isolated adapter module | Proposed; accepted in principle 2026-11-30; implementation blocked on ODVA Volume 8 |
| [0002](0002-l5x-project-model.md) | A controller project from an L5X file, as declarations | Accepted 2026-12-30 |
| [0003](0003-logix-snapshots.md) | Snapshots of Logix tag values, as a file | Accepted 2026-12-31 |
| [0004](0004-api-and-cli-freeze.md) | What changes before the API and the command line are frozen | Proposed 2027-01-01 |
