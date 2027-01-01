# go-ethernetip Releases

## v0.27.0

**Date:** 2027-01-01
**Previous release:** v0.26.0

## Summary

The deliberate breaks before the API is frozen, as
[ADR 0004](docs/adr/0004-api-and-cli-freeze.md) decides them, in one release:
one form of `Close`, options that can fail, defaults that no program can
change, and generated code that chooses no transport class in silence.
[docs/upgrading.md](docs/upgrading.md#v0270) has what to write instead. Nothing
here was used with a physical controller.

## Changes

### Breaking

- **scanner**, **client**: `Scanner.Close`, `IO.Close` and `Conn.Close` take no
  context. Write `Close()`, or `Shutdown(ctx)` for a bound of your own. Who
  notices: every program that closes one of them, at compile time.
- **implicit**: `Connection.Close` returns an error. Who notices: code that
  passes it as a `func()`.
- **implicit**: `EndpointOption` can fail, and `NewEndpoint` is gone. Write
  `ListenConn(conn, opts...)`, which returns an error. `WithCloseTimeout`
  refuses a duration that is not positive (`ErrInvalidOption`); it ignored it.
- **logix**: `ClientOption` can fail, and `NewClient` is gone. Write
  `New(doer, opts...)`, which returns an error. `WithMaxData` below 64,
  and `WithMaxTagListReplies`, `WithMaxTagListData` and
  `WithMaxTemplateReplies` below 1, are `ErrInvalidOption`; they were ignored.
- **logix**: `StringTemplate` is a function that returns a new `*Template`.
  Write `logix.StringTemplate()`.
- **server**: `DefaultIdentity` is a function. Write
  `server.DefaultIdentity()`; a program that assigned to it passes
  `WithIdentity`.
- **eds**: `Connection.Classes` takes the place of `Connection.Class`: all
  classes that the file flags, in order, and an empty list for none (-1
  before).
- **eds**: for a connection that allows the transport classes 0 and 1,
  `GenerateGo` writes two functions, with the suffixes `Class0` and `Class1`,
  and none without. It wrote one, for class 0, and did not say so. Who notices:
  a program that generates its package again. `Class0` is what it had.

### Added

- **client**: `Conn.Done` and `Conn.Err`, when and why a Class 3 connection
  ended. `Conn.Shutdown`.
- **scanner**: `IO.Shutdown`, which tells of code of the application that was
  left running.

### Changed

What a program may notice, and the compiler does not tell:

- **scanner**: `IO.SetOutput` fails with `ErrClosed` once the connection has
  ended for good. It took the data, and sent it nowhere. While `Reconnect` opens
  the connection again it takes the data as before.
- **scanner**: `Scanner.Close` and `Scanner.Shutdown` return the error of a
  Forward_Close that had no success, as `IO.Close` did.
- **client**: closing a `Conn` is also bounded by the client's
  `WithCloseTimeout` (5 s by default), when the context allows more.
- **client**, **server**, **implicit**: a `Close` that waits for an earlier one
  past its own bound says so, with an error that matches `ErrClosed` and
  `context.DeadlineExceeded`. It returned nil.
- **logix**: `Client.Template` returns a copy. A caller that changed the
  template changed it for every later decoding of the client.

### Documentation and tests

- [API.md](API.md#lifecycle) has the rules of `Close` and `Shutdown`, one set for
  the seven types, and the same tests check them for each: repeated, at the
  same time, from a callback, and past the bound.
- [API.md](API.md#conventions) states that an interface which applications
  implement gets no further method.
- Two findings of the scheduled fuzzing of 2027-01-01: the capture reader of
  the tests took a UDP datagram without data for a message, and
  `FuzzDecodeForwardClose` did not allow for the largest path, which can be 2
  octets longer when it is encoded again. The library was not at fault.

---

## v0.26.0

**Date:** 2027-01-01
**Previous release:** v0.25.0

## Summary

Hardening before the API is frozen (fifth milestone of
[docs/ROADMAP.md](docs/ROADMAP.md)): the corrections of four independent
reviews, each with a test. The API has additions only; what behaves otherwise
is under Changed. Nothing here was used with a physical controller.

## Changes

### Added

- **server**: a Class 3 connection to the Message Router is also accepted when
  its path ends in the connection point 1. A recorded originator asks so, and
  a Logix controller accepts it. Another point is refused as before (0x0315).
- **eds**: `ErrInvalid`, which the errors of the typed views, `ParseEPATH`,
  `Build` and `GenerateGo` match. Their texts are as before.

### Changed

What a program may notice:

- **client**: an answer with the encapsulation status 0x64 (invalid session
  handle) ends the session. Before, the client went on with a session that the
  target did not know. With `WithAutoReconnect` the next request opens another.
- **client**: a `Conn` belongs to the session it was opened in, and ends with
  it also when that session ended while it was opened.
- **client**: `GetAttributeList` refuses an answer with other attributes, or in
  another order, than it asked for, and octets after the last one
  (`ErrProtocol`).
- **cip**: `ParsePath` and `ParseRoute` refuse a number that readers disagree
  about: a decimal one with a leading zero (`@4/0100`, `1/010`, also `01`), and
  `0b1`, `0o7` and `1_000`. They were read by Go's syntax, in which `0100` is
  64. Nothing is reinterpreted: what is still accepted has the value that it
  had. Write `100`, or `0x40`. A program that ignores the error of
  `ParseRoute` has no route then, and addresses the target itself: check it. The reserved logical segment type 7 is not
  encoded.
- **eds**: numbers of an EDS file are decimal or, after `0x`, hex: `010` is ten
  and no longer eight, and `0b1`, `0o7` and `1_000` are errors. `Validate` warns
  of each number whose value changes by this, with both values.
- **eds**: a hex value of an `EnumN` entry of a signed type is its two's
  complement, as in the limits: `0xFF` of a SINT is -1. `Validate` reports a
  section that is there twice, and limits that are not finite, as errors.
  `Build` uses `SpecConnection.RPI`, with a parameter for each different one,
  and refuses an assembly above `MaxAssemblySize` or named twice.
- **implicit**: `IOMetrics.OnIOReceived` gets the size of the datagram, as
  `OnIOSent` does, and no longer that of its payload.
- **scanner**: `Open` returns the error when the connection timed out before it
  returned, and copies its configuration. A reopening ends when the client is
  closed (`ErrClosed`). `Close` during a reopening does not wait for a target
  that does not answer the dial.
- **server**: the connections that share a multicast production have one
  transport class; another is refused with 0x0131. Class 0 data is sent without
  a sequence count.
- **logix**: a binding with `WithoutAccessCheck` asks for the external access
  too, and does not write to a tag that the controller tells is Read Only. A
  session with the handle of the last one but another connection ends the
  bindings (`ErrChanged`). `WriteTags` ends at a large value that finds no
  session, as it did at a small one.
- **logix**: a template whose last name has no end is `ErrProtocol`.
- **logixproject**: the comparison with a locked controller is indeterminate
  (`CodeChange`): it does not tell whether its tags changed meanwhile.
  `GenerateGo` makes no binding for what is in an array of several dimensions,
  which `logix.Bind` refuses.

### Fixed

- **client**: a reply that arrived before the write of its request failed is
  used. A caller that gives up no longer ends the connection attempt that
  others wait for, and the error of an attempt that ended with its context
  matches `ErrTimeout` or `context.Canceled`. A deadline is named
  (`context.DeadlineExceeded`) also when the socket fails a moment before the
  context reports it, for `ListIdentity` too. A partial answer to a Multiple
  Service Packet is taken for one only when it is of that service. An IPv6
  address in brackets without a port gets the port.
- **implicit**: a connection whose goroutine was held up does not time out when
  its data arrived meanwhile. `Shutdown` stops all connections before it waits
  for the first. A failed `Open` with a multicast group leaves no goroutine and
  delivers nothing. A read deadline on the application's socket does not make
  the endpoint spin. Connections that were closed from their own callback are
  let go once it returned.
- **scanner**: `Close` sends every Forward_Close before it waits for a callback.
- **server**: `Serve` goes on after a moment without descriptors or memory.
  `Shutdown` keeps its bound with TLS peers that read nothing and with a shared
  endpoint whose socket hangs. A Class 3 connection does not end when a request
  arrives as its timer fires. A Set_Attribute_Single cannot overwrite an output
  that a connection takes at the same moment.
- **logix**: a structure array with more than 65536 members can be bound as a
  whole. Too few answers of an application's `Doer` are `ErrProtocol` and no
  panic.
- **logixsnapshot**: `Take` with a client that is not connected yet.
- **eds**, **logixproject**: many members or tags of one name no longer take
  quadratic time.

### Tests

- `FuzzNumbersKeepTheirMeaning`: no number of a path or a route has another
  value than in v0.25.0; it has the same one or is refused.
- Six more fuzz targets: Forward_Close, the text of paths and routes, connection
  parameters, the fixed items of the common packet format, EPATHs of EDS files
  and capture files.

---

## v0.25.0

**Date:** 2026-12-31
**Previous release:** v0.24.0

## Summary

The values of chosen Logix tags can be saved in a file and compared later.
The library part of the fourth milestone of
[docs/ROADMAP.md](docs/ROADMAP.md). It only reads from a controller, and it
was not used with a physical one. The API has additions only.

## Changes

### Added

- **logixsnapshot**: a new package. `Take` reads the tags you name, with their
  types and the time of each, and says of every value that it could not read
  why. A snapshot is not of one instant: two tags, or two members, can be from
  different scans. When the tags or the identity change meanwhile, or the
  connection as far as the `client.Doer` tells, there is no snapshot
  (`logix.ErrChanged`).
  `Snapshot.Write` and `Parse` have one file format, version 1, and one set of
  checks: JSON in which the logical values of the supported types come back with
  the same bits, 64-bit integers, NaN and infinity included, and one state has
  one text. It is no image of the memory of the controller. That a file is in
  the one form does not show who wrote it or that nobody changed it.
  `Compare` tells whether the types agree and whether the values are equal,
  each by itself, and beside them whether the identity and the project
  fingerprint are the same. What neither snapshot knows, such as the external
  access of a tag, is indeterminate and not compatible.
  See [docs/SNAPSHOT.md](docs/SNAPSHOT.md) and
  [ADR 0003](docs/adr/0003-logix-snapshots.md).
- **logix**: `Client.Kind` tells how a listed tag may be read: as a whole, by
  its members only, or not at all.

---

## v0.24.0

**Date:** 2026-12-31
**Previous release:** v0.23.0

## Summary

The emulation of a Logix controller holds what a project declares besides
tags and types: aliases, the access of members, constants. A project from an
L5X file can be served as a simulated controller. The library part of the
third milestone of [docs/ROADMAP.md](docs/ROADMAP.md). It is a simulation:
no logic runs, and nothing here was compared with a physical controller.
The API has additions only; see Changed and Fixed for what the emulation
does otherwise.

## Changes

### Added

- **logixsim**: a new package that serves a Logix project (`l5x.Project`) as a
  simulated controller: tags, data types, aliases, access, constants and the
  values in the file. `Report` lists what was left out or is not known, with a
  code each. The offsets come from rules that name their evidence (`Rules`);
  a type with a member that no evidence covers is left out with its tags, for
  example one with a LINT or an array of structures. A `Scenario` sets values
  at given times, on a clock that a test moves (`Player.Advance`) or in real
  time (`Player.Run`), for as long as the tags are those it was checked
  against. `Controller.Inject` makes requests fail (`Fault`): refused, late,
  the answer lost, the connection lost before or after the write.
  `Controller.Load` replaces the project while clients are connected. See
  [docs/L5X.md](docs/L5X.md#simulated-controller).
- **logix**: `TagServer.Intercept` is given each read and write of a tag, to
  delay it, to answer in its place, or to do something after it.
- **server**: `DropReply` and `EndConnection`, for a request handler: no
  answer to the packet in hand, or the end of its connection.
- **logix**: `TagServer.AddAlias` adds another name for a tag, an element, a
  member or a bit. It shares the storage, and the access through it is the
  least on the way: an alias never opens what its target closes.
- **logix**: `TagServer.SetMemberAccess` sets the external access of a
  template's member. A structure with a member of less access cannot be
  written, or read, as a whole (1756-PM020H, page 33). `SetAllMemberAccess`
  sets several members in one step.
- **logix**: `TagServer.SetConstant`: no client writes the tag.
- **logix**: `TagServer.SetAll` sets several values in one step. `CheckAll`
  checks them against the tags and constants there are, and `SetAllAt` sets
  them only while these have not changed.
- **logix**: `TagServer.Replace` changes the tags, templates and program
  name for those of another `TagServer` in one step, with another change
  mark. The other one gives them away and is empty afterwards.

### Changed

- **logix**: the emulation's tag list has the octets of an element in
  attribute 7 of the Symbol object, as recorded controllers do; it was 0.

### Fixed

- **logix**: the emulation served a BOOL member at bit 8 to 31 of its host
  as an array of DWORDs. It is one BOOL, as `Template.Decode` and `Bind` read
  it (1756-PM020H, page 47). `AddTemplate` refuses a bit above 31; an array
  of BOOL needs a type with a dimension.

---

## v0.23.0

**Date:** 2026-12-30
**Previous release:** v0.22.0

## Summary

Logix projects from L5X files: read as declarations, compared with each
other and with a controller, and turned into Go code with checked bindings.
The library part of the second milestone of
[docs/ROADMAP.md](docs/ROADMAP.md). Additions only.

## Changes

### Added

- **l5x**: a new package that reads an L5X export of Studio 5000 Logix
  Designer as declarations: data types with their members, the tags of the
  controller and of programs with usage, external access and constant, and
  the values as exported. An alias leads to its storage with the least
  access on the way. A value has a state (not given, given, partial, not
  understood) and is never a zero for want of one; an access that the file
  does not say is unknown and permits nothing. Safety parts are listed as
  excluded, with a stable code (`Exclusion.Code`), and what is not read is
  counted. `ProblemCodes` and `ExclusionCodes` list the codes and say which
  leave a declaration open. Every record is bounded by `Limits`. No offsets.
  See
  [docs/L5X.md](docs/L5X.md) and
  [ADR 0002](docs/adr/0002-l5x-project-model.md).
- **logixproject**: a new package above `l5x` and `logix`. `Compare` and
  `CompareController` report for each data type, program and tag that a
  project declares whether another project, or a controller, has it:
  compatible, incompatible, indeterminate or excluded. What cannot be
  verified is indeterminate and never compatible, which includes what no
  controller tells (constants, the access of members, aliases);
  `Report.OutcomeAccepting` is for a caller who answers for it.
  Each reason has a stable code, the member it is about, what the two sides
  have (`Required`, `Actual`) and the code of an exclusion, and what only the
  other side has is listed with its kind (`Report.Additional`). An
  `Acceptance` is for one declaration or for all.
  `Fingerprint` and `FingerprintSelection` identify the declarations of a
  file, not the project a controller runs.
- **logixproject**: `GenerateGo` writes a Go package for a project: a struct
  per data type and a checked binding per tag. The access in the project
  comes on top of the checks of `logix.Bind`: a constant, an alias and a tag
  or structure that is Read Only get a binding without a write, and what is
  hidden or unknown gets none.
- **l5x**: the external access in a data type of a class or family without a
  known meaning is unknown (`DataType.Recognized`, problem `class-unknown`);
  a hidden member is marked and not writable (`Reference.Hidden`).
- **logix**: `BindReadOnly` and `ReadBinding`, a binding that cannot write.

### Fixed

- **client**: `Client.ForwardClose` and `Conn.Close` take the reply of a
  recorded Logix controller that repeats the triad and the path size of the
  request and has no application reply. They returned `ErrProtocol`, although
  the connection was closed. Any other reply that does not decode still is
  `ErrProtocol`, and `cip.DecodeForwardCloseReply` is unchanged.

---

## v0.22.0

**Date:** 2026-12-30
**Previous release:** v0.21.0

## Summary

Checked access to the tags of a Logix controller: a Go type is compared
with the controller's own description of a tag before the first value, a
change of the controller is noticed before a write, and several tags have
one outcome each. The first milestone of
[docs/ROADMAP.md](docs/ROADMAP.md). Additions only.

## Changes

### Added

- **logix**: `Bind[T]` compares a Go type with a tag, or an element or
  member of one, and returns a `Binding` that reads and writes it. The
  layout comes from the controller's template; an ambiguous one is refused,
  and so are the structures 1756-PM020H does not allow to be accessed as a
  whole, unless they are bound `ByMember`. `WriteMembers` writes the
  members named. A binding writes only a tag whose external access the
  controller gives as Read/Write; any other, unknown included, is refused
  before anything is sent (`WithoutAccessCheck` for a target that does not
  tell it). The low-level writes are unchanged: the controller enforces the
  access. `Timer`, `Counter` and `Control` for the predefined
  structures. New errors: `ErrMismatch` (`MismatchError`), `ErrAccess`,
  `ErrChanged`.
- **logix**: change detection with class 0xAC (`ReadChangeMark`,
  `CheckChanges`, `ErrNoChangeMark`). The templates the client holds are
  dropped with a change, with `Refresh` and with the end of the session;
  before, they were kept as long as the client.
- **logix**: `ReadTags` and `WriteTags` for several tags with one result
  each; `Outcome` and `OutcomeOf` tell a refused write from one that was not
  sent and one whose fate is unknown (`ErrOutcomeUnknown`), which is never
  repeated; `Poll`.
- **logix**: `Browse` lists the tags of the controller and all programs with
  their kind; `WithExternalAccess` adds the external access to it and to
  `ListTags`.
- **logix**: the emulation serves class 0xAC (`ChangeMark`) and an external
  access per tag (`SetAccess`).

### Fixed

- **logix**: `Template.Decode` gave the wrong bit for a BOOL member above
  bit 7 of its host (1756-PM020H, page 47: up to bit 31), as in the control
  word of a predefined structure.
- **logix**: `Write` of a value in several fragments that fails after the
  first one matches `ErrOutcomeUnknown`: a part may have been written. The
  error still matches what it matched before.

### Tests

- Interop on ethernetip-interop v0.11.0, both ways: every reference client
  against the emulation, and this client against cB-Sigma's enip, with
  members of nested structures, structures as a whole, program tags and a
  read-only tag; Go types and several tags against the four Logix servers;
  a write that gologix leaves without an answer is reported as unknown, and
  one to ab_server, which does not tell the access of a tag, is not sent.
- Change detection rests on the manual, the recorded answers of a 1756-L63
  and the emulation. No live run against an independent implementation: cpppo
  6.1.0 has class 0xAC but leaves the number of attributes (1756-PM020H,
  page 52) out of its answer, which is refused; the others have no such
  object.
- enip v0.2.1 answers a member of an array element from another element, with
  success ([cB-Sigma/enip#11](https://github.com/cB-Sigma/enip/issues/11)).
  The test holds that wrong answer apart from the passes and fails
  when enip answers differently.

---

## v0.21.0

**Date:** 2026-12-24
**Previous release:** v0.20.4

## Summary

One source, an IPv4 address or an IPv6 /64, has a share of each pool of
the server, below the pool's total: the registered sessions (`WithMaxSessionsPerSource`, new), the TCP
connections, registered or not, counted from accept, and the CIP
connections (`WithMaxConnectionsPerOriginator`, now on by default).

Breaking in behaviour only (docs/upgrading.md has code).

## Changes

### Breaking

- **server**: one source, an IPv4 address (an IPv4-mapped IPv6 address
  counts as its IPv4 address) or an IPv6 /64, holds at most its share of
  each pool, strictly below the pool's total when the total is above 1:
  of the sessions `WithMaxSessionsPerSource` (default `max(1, n/8)` of
  `WithMaxSessions`: 8 of 64), beyond which RegisterSession answers
  0x0002 (`LimitSessionsPerSource`); of the TCP connections, registered
  or not, an eighth of them and at least one more than its sessions (18
  of 144 by default, 2 of 18 with `WithMaxSessions(1)`, at most the
  total minus one with `WithMaxSessionsPerSource` raised), beyond which a
  new connection is closed at accept, before the TLS handshake, the
  Authorizer and RegisterSession (`LimitTCPConnectionsPerSource`); of the
  CIP connections `WithMaxConnectionsPerOriginator` (default
  `max(1, n/8)` of `WithMaxConnections`: 16 of 128). The connections
  whose remote address has no IP address (an application's listener,
  `UseListeners`) share one share. Before, only the pools' totals applied, and
  `WithMaxConnectionsPerOriginator` when it was set, by exact address. Who
  notices: a deployment or a test where more clients than a share reach the server from one address (one host, or a NAT gateway)
  or from one IPv6 /64.
- **server**: `WithMaxConnectionsPerOriginator(0)` means the default
  share, no longer no limit; `New` refuses a share at or above its pool's
  total (`WithMaxSessionsPerSource`, `WithMaxConnectionsPerOriginator`)
  with `ErrInvalidOption`, unless the total is 1. Who notices: an
  application that sets `WithMaxConnectionsPerOriginator` to 0 or to
  `WithMaxConnections` or more.

### Additions

- **server**: `WithMaxSessionsPerSource`; the limits
  `LimitTCPConnectionsPerSource` and `LimitSessionsPerSource`, reported
  as `LimitTCPConnections` and `LimitSessions` are (`EventLimit`,
  `EventConnectionRefused`, `SecurityEvent.Count`).

### Fixes

- **server**: a connection that ends while its RegisterSession is being
  decided (`Server.Disconnect`, also from the Authorizer or the security
  events) registers no session. Before, the session it registered after
  its end stayed in the session table, holding one place of
  `WithMaxSessions` until the server closed.

### Tests

- **server**: the shares from IPv4 and IPv6 sources, an IPv6 /64 as one
  source, connections without an IP address, a decision of the
  Authorizer pending, a connection that sent nothing and a registered
  session holding their place, small totals, the defaults and the
  options' validation; the reports of `LimitTCPConnectionsPerSource`
  bounded as those of `LimitTCPConnections` are; the tests that fill a
  pool give each connection a source of its own;
  `TestRegisterSessionAfterDisconnect` (the session of a connection
  ended while its RegisterSession is decided, and its places given back
  once).

---

## v0.20.4

**Date:** 2026-12-13
**Previous release:** v0.20.3

## Summary

The interop suite runs against ethernetip-interop v0.10.4 (was v0.10.3). No library change.

## Changes

### Tests

- The interop suite pins the thirteen reference images of ethernetip-interop v0.10.4 by multi-arch digest, from its release manifest. The images are rebuilt from the same upstream pins as v0.10.3. Matrix unchanged: 211 passed, 0 failed, 153 not applicable.

---

## v0.20.3

**Date:** 2026-12-13
**Previous release:** v0.20.2

## Summary

The interop suite runs against ethernetip-interop v0.10.3 (was v0.10.1), whose gologix 0.45.0-beta serves the tag list. No library change.

## Changes

### Tests

- The interop suite pins the thirteen reference images of ethernetip-interop v0.10.3 by multi-arch digest, from its release manifest. Its gologix is 0.45.0-beta (was 0.44.0-beta): its server serves the Logix tag list, and the client's tag list against it passes (was not applicable). Matrix: 211 passed, 0 failed, 153 not applicable (was 210 passed, 154 not applicable).

### Documentation

- README: the reference versions (cpppo 5.8.0, libplctag 2.7.3, gologix 0.45.0-beta, pylogix 1.1.8) and the comparison cells that changed with them: gologix's target answers ListServices and serves the tag list, ab_server serves the tag list, and libplctag routes unconnected requests.

---

## v0.20.2

**Date:** 2026-12-12
**Previous release:** v0.20.1

## Summary

The interop suite runs against ethernetip-interop v0.10.1 (was v0.10.0). No library change.

## Changes

### Tests

- The interop suite pins the thirteen reference images of ethernetip-interop v0.10.1 by multi-arch digest, from its release manifest. They are rebuilt from v0.10.0's upstream pins, with no adapter, contract or fixture change. Matrix unchanged: 210 passed, 0 failed, 154 not applicable.

---

## v0.20.1

**Date:** 2026-12-12
**Previous release:** v0.20.0

## Summary

Removes unreachable code from the Forward_Open size negotiation of v0.20.0 (Codecov on #76). The interop suite runs against ethernetip-interop v0.10.0 (was v0.9.3) and parses the EDS cpppo generates. No behaviour change.

## Changes

- `client`: negotiation no longer keeps a set of sizes and services already tried. The size only goes down, and the service only goes from Large_Forward_Open to Forward_Open, so no attempt can repeat. A table test covers the limit helper, where 0 means no limit. Behaviour is unchanged.

### Tests

- The interop suite pins the thirteen reference images of ethernetip-interop v0.10.0 by multi-arch digest, from its release manifest. Its upstream pins include cpppo 5.8.0 (was 5.2.5), libplctag 2.7.3 (was 2.7.2) and pylogix 1.1.8 (was 1.1.7). Matrix: 210 passed, 0 failed, 154 not applicable (was 209 passed, 155 not applicable).
  - go-ethernetip reads ab_server 2.7.3's tag list (0x55).
  - libplctag 2.7.3 sends its unconnected attribute requests with their route path. They are now tested unconnected, no longer forced onto Class 3.
- `TestCpppoEDS` parses the EDS that cpppo 5.8.0 generates (the cpppo image's `print-eds`) for the `opener-sample` and `adapter` fixtures. It checks the identity, the Class 1 input-only connection and the assembly against the fixture, and that formatting and parsing again is stable. INTEROPERABILITY.md and FEATURE-STATUS.md describe this as one independent generator, not a corpus.

---

## v0.20.0

**Date:** 2026-12-12
**Previous release:** v0.19.0

## Summary

Forward_Open size negotiation for Class 3 connections, opt-in. It was
found by comparing what libplctag 2.7.3 does with what go-ethernetip did.

## Changes

- **`client.ConnectionOptions.NegotiateSize`** lets the target settle a Class 3 connection's size and service when it refuses the first Forward_Open:
  - A Large_Forward_Open refused as not supported (0x08) is sent again as a Forward_Open of at most 511 octets.
  - A refusal with extended status 0x0109, 0x0127 or 0x0128 names, in its additional status, the largest size the target accepts: in both directions, O->T, or T->O. The client tracks each limit separately. It asks again with the largest size within every limit named so far, only when that is smaller than the size refused and still carries a Class 3 message. A later limit never raises an earlier one.

  Each attempt has a new triad and connection ID. No size and service is tried twice, and at most `client.MaxOpenAttempts` (4) Forward_Opens are sent. Any other refusal, or the last one, is returned as before, and 0x0126 (configuration size) is not negotiated. Each retry is logged at info level.

  Evidence: the meaning of the additional status follows IEC 61158-6-2:2019 Table 186. OpENer puts the correct I/O size after 0x0127/0x0128, ab_server 2.7.3 puts its supported size after 0x0109, and libplctag 2.7.3 reads that size as a ceiling. Tested with scripted targets and by hand against ab_server 2.7.3's `--no_large_fo` and `--reject_size`.
- **`client.Conn.Options`** returns the options a connection was opened with: the defaults filled in, and the size and service the target accepted.
- **`client.Conn.Do` enforces the connection size.** A request larger than the size less the 2-octet sequence count is refused with `ErrInvalidOption` before it is sent. Before, it was sent, and a target could refuse it or, like this library's server, serve it anyway.
- **`logix` over a `*client.Conn`** defaults to the connection's size less 40 octets when that is below 480, so its requests fit the connection. `WithMaxData` still overrides it.
- **Server: a Class 3 Forward_Open too small for a message is refused with the largest size accepted** (511, or 65535 for Large_Forward_Open) after 0x0127/0x0128. That is what the additional status means. Before, the server sent the smallest size it accepts.
- **docs/LIMITATIONS.md** says what negotiation does not do, and that replies larger than the T->O size are accepted. **INTEROPERABILITY.md** no longer says ab_server has no Read-Modify-Write; it has one since 2.7.3.

## Compatibility

New API: `NegotiateSize`, `MaxOpenAttempts`, `Conn.Options`. Behaviour changes:
- `Conn.Do` refuses a request that does not fit the connection.
- `logix` sends smaller requests over a Class 3 connection under 520 octets.
- The server's additional status after 0x0127/0x0128 for an undersized Class 3 connection is now its largest size.

Without `NegotiateSize`, `OpenConnection` sends one Forward_Open, as before.

---

## v0.19.0

**Date:** 2026-12-11
**Previous release:** v0.18.2

## Summary

Closes the gaps of the repository audit against otfabric/engineering policy
1.11 (review rules).

## Changes

### Docs

- Claim levels (PROTO-R02): FEATURE-STATUS.md and INTEROPERABILITY.md now
  use the policy's four levels. Implemented means unit-tested. Tested means
  also exercised end to end between the library's own ends. Interop
  verified means tested against a named, digest-pinned independent
  implementation in CI. Certified: none. The rows that say e2e are marked
  Tested; every other row keeps the lower level.
- Corrected two claims stronger than the evidence:
  - STANDARDS.md said "four independent implementations"; it now says
    thirteen, in the directions each supports.
  - README said "all thirteen, both directions"; it now says four in both
    directions, eight as originator, one as target.
- SECURITY.md has a table of every bound on untrusted input, with its
  default and where it is set. It now includes the decoder bounds (common
  packet format items, EPATH segments, Get_Attribute_List attributes).
- Package documentation for `cip` and `server`.
- TESTING.md: the note on where `OnData` runs is corrected; it was stale.
- Data ownership (SAFE-R02): API.md has a table of who owns the data at
  each surface (decoders alias their input, client replies and `Input`
  are copies, setters copy, callbacks borrow) with the test of each.
  `Assembly.SetData` and `IO.SetOutput` say that they copy.
- Catalog provenance (PROTO-R01): every entry of `cip/catalog.json` names
  its source, and `make generate` refuses one without. The 187 entries
  that had none (general status, Connection Manager extended status,
  data types, device types) now cite them. The names were checked code by
  code against Wireshark 5.0.0 (`packet-cip.c` value tables) and pycomm3
  1.2.16, with 0x0133 from OpENer. CATALOG.md has a Source column in every
  table.

### Tests

- Benchmarks (PERF-R01):
  - The benchmarks use `b.Loop`.
  - `make bench` runs six times and summarises the result with a pinned
    benchstat.
  - TESTING.md gives fresh figures with the date, commit, machine, Go
    version, command and confidence intervals.
  - A stale figure in docs/DELIVERY_REPORT.md is replaced by a link to
    TESTING.md.
- The interop result record (`interop/results/matrix.json`) names the image
  digest of every reference implementation, and INTEROPERABILITY.md shows
  them.
- Failures on main (TEST-R01): TESTING.md says how a failure on `main` is
  handled. A scheduled run of `fuzz.yml` or `interop.yml` that does not
  succeed now opens an issue (`scheduled-failure.yml`), or comments on the
  open one. The nightly failures
  of 2026-11-15 to 11-29 are recorded (#66, #67).
- The nightly `GOARCH=386` job runs every package, not only the codecs.
- Two timing margins that a slow macOS Intel runner exceeded, with their
  causes: `TestBlockedOnDataKeepsConnections` (a 100 ms timeout across a
  round's waits) and `TestHostileNestingDepth` (a 3 s wall-clock bound on
  linear work of about 40 ms).
- Aliasing tests (SAFE-R02): `TestOnDataBorrowed`, `TestOnInputBorrowed`,
  `TestInputOwned`, `TestResponseDataOwned` (unconnected, Class 3, `Do`),
  `TestAssemblyDataCopied`, `TestSetProducedCopies`, `TestSetOutputCopies`.
  `TestSetDataLifetime` no longer logs a result it does not check.

### Errors

- ERRORS.md says for every sentinel whether retrying can help (ERR-R01),
  and lists the errors that were missing: `encap.ErrTruncated`,
  `encap.ErrMalformed`, `encap.ErrTooLarge`, `implicit.ErrMalformed`,
  `*client.RefusedError` and `*eds.SyntaxError`.
- A listener that cannot be opened now fails with an error that names the
  package: `server.Listen` ("server: listen tcp4 …"), the I/O endpoint of
  `server.New` and `scanner.New` ("server: I/O endpoint: implicit: listen
  udp4 …", "scanner: I/O endpoint: …") and `implicit.Listen`. The
  `*net.OpError` is still wrapped, so `errors.As` finds it.

### Fixes

- `client`: a `Connect` whose deadline passed during the dial or the TLS
  handshake failed with an error that did not match `ErrTimeout`, which
  ERRORS.md promises for every deadline (it matched only
  `ErrConnectFailed` and `context.DeadlineExceeded`). It now matches all
  three, like a deadline in the RegisterSession exchange. A cancellation
  is still not a timeout. Found by the 32-bit test run below.
- `eds`: a parameter default out of the range of `int64` is refused before
  it is converted (the conversion was done first, though its result was
  then discarded).
- `client`: the error of a connection attempt whose transport was abandoned (it did not return within 100 ms of its context) now wraps the context's error, `context.DeadlineExceeded` or `context.Canceled`, besides `ErrTimeout`. ERRORS.md states this exception to the cancellation rule.

### Lifecycle

- Close is safe to call more than once and from multiple goroutines
  (lifecycle.md, Close contract). A later `Close` or `Shutdown` of
  `server.Server`, `client.Client`, `client.Conn`, `scanner.Scanner`,
  `scanner.IO`, `implicit.Endpoint` and `implicit.Connection` now waits
  for the first to return, within its own bound. Before, it returned nil
  at once, possibly before the first had released the resources. Called
  from application code that the library runs, it still returns at once.
  Past its bound it returns an error that matches `ErrClosed` and the
  context's error.
- `client.Client` has `Done` and `Err`: the channel is closed when the
  first `Close` returned, and `Err` then matches `ErrClosed`. A lost
  session does not end a client.

### Scanner

- `scanner.Reconnect` is bounded and classified (RES-R01).
  - New `MaxAttempts` and `MaxElapsed` bound the reopening. When it gives
    up, the connection ends: `Done` is closed, and `Err` wraps the last
    failure ("reconnect gave up (…)").
  - Behaviour change: the reopening now stops at once on a failure that
    repeating cannot change (`ErrInvalidOption`, `ErrRefused`,
    `ErrUnsupported`, `ErrProtocol`). Before, it retried those forever.
  - CIP refusals, a lost or refused session and a missing answer are
    still retried. Without a bound, it retries as before.
### API

- `client.DiscoverOptions.Listener` (a `client.PacketListener`; a `*net.ListenConfig` is one) supplies the discovery socket (another network namespace, a proxy, a test transport), as `WithDialer` does for a `Client` (API-R03). `scanner.WithMetrics` gives a scanner's own I/O endpoint its `IOMetrics`; with `WithEndpoint` it is refused (`ErrInvalidOption`). `implicit.ListenConn` and `logix.New` are the constructors that check their argument and return an error (API-R02); `NewEndpoint` and `logix.NewClient` stay.

### Observability

- `client.EventMalformed`: what the target sends that does not decode is a security event keyed by its session (and the Class 3 connection), with `Count` for the coalesced packets the reader dropped (OBS-R02). An `IOMetrics` that implements the new `ethernetip.IODropConnMetrics` gets `OnIODroppedConn`, with the connection ID of the dropped datagram, in place of `OnIODropped`.

---

## v0.18.2

**Date:** 2026-12-11
**Previous release:** v0.18.1

## Summary

The interop suite runs against ethernetip-interop v0.9.3 (was v0.8.2). No library change.

## Changes

### Tests

- The interop suite pins the thirteen reference images of ethernetip-interop v0.9.3 by multi-arch digest, taken from its release manifest. Their upstream pins are those of v0.8.2; the images are rebuilt on new base images, the Go adapters with golang 1.27.5 (GO-2026-7038). The run gives the same result as with v0.8.2, row for row: 221 pass, 0 fail, 160 N/A, 2 skipped. INTEROPERABILITY.md is regenerated.
- `TestWiresharkDissects` (`interop/tlspeers`) reads tshark's fields from its standard output only. tshark writes its own diagnostics to standard error (tshark 5.0 reports a missing JSON dictionary on every run), and these were parsed as dissection results and failed the test. They are still shown when tshark fails.

---

## v0.18.1

**Date:** 2026-12-11
**Previous release:** v0.18.0

## Summary

A patch release on v0.18.0 that closes the notes of the independent
review of v0.16.0..v0.18.0 (Q24).

## Changes

### Fixed

- **client**: the timer that abandons the reader of a session lost over a
  `WithDialer` connection, 100 ms after the connection's Close started,
  no longer fires after `Shutdown`: `Shutdown` stops it (and bounds that
  reader itself), and the reader's end stops it when the reader ends
  first. Before, it could run once after `Shutdown` returned, with no
  effect.
- **implicit**: the joins of a `MulticastConn` that have not returned are
  counted as they start and end, not by a scan of the memberships at each
  new join; the bound (16) is unchanged.

### Tests

`TestShutdownStopsReaderGrace`, `TestReaderEndStopsGrace`,
`TestGraceExpiredAfterShutdown`, `TestGraceNotStartedOrSpent`, and
`TestSecurityEventsNotHeldByBlockedShutdownConsumer` (OBS-R03: while an
`IOMetrics.OnIODropped` that blocks holds the I/O endpoint's Shutdown
until the bound, the security events that wait are reported on their own
lanes and none is dropped; the review's second note, which this shows
needs no change).

---

## v0.18.0

**Date:** 2026-12-11
**Previous release:** v0.17.0

## Summary

A minor release on v0.17.0: an I/O endpoint serves a socket of the
application's, so that several endpoints share one UDP port, in one
process or across processes (a scanner and an adapter on one host, both on
2222, as a device that is both uses one port). Such a socket is
application code, run within the bounds of the endpoint's `Close` and
`Shutdown` (CONC-R01, CONC-R02).

## Changes

### Breaking

- **implicit**: `NewEndpoint` takes an `implicit.Conn` (was a
  `*net.UDPConn`). A `*net.UDPConn` is a `Conn`, so every call compiles and
  behaves as before. Who notices: code that stores `NewEndpoint` as a
  function value of the old type, or implements an interface with its old
  signature; it does not compile until the type is changed. Downstream:
  ethernetipctl and ethernetip-interop do not call `NewEndpoint` and are
  not affected. No behaviour changes for an endpoint on a `*net.UDPConn`.

### Added

- **implicit**: `Conn`, the socket an endpoint reads and writes, and
  `MulticastConn`, a `Conn` that joins groups and chooses the interface of
  multicast datagrams itself; an endpoint on another `Conn` opens no
  multicast connection (`ErrUnsupported`).
- **implicit**: `Endpoint.Consumes(id)` reports whether a connection of
  the endpoint consumes a connection ID, for a `Conn` that routes the
  datagrams of a shared port.
- **implicit**: `Endpoint.LocalAddr` reads the address of a `Conn` whose
  `LocalAddr` is not a `*net.UDPAddr` from its text.

A `Conn` that is not a `*net.UDPConn` is application code:
- its read runs inside the accounting of the receiving goroutine, and its
  write inside that of the connection's cyclic goroutine;
- `JoinGroup`, `LeaveGroup` and `Close` run in order on a goroutine of the
  endpoint's own, never under the endpoint's lock (so they may call
  `Consumes`) and never on the caller of `Close` or `Shutdown`, which stop
  waiting for them at their bound and count them (`Abandoned`);
- `Open` of a multicast consumer waits for `JoinGroup` until the close
  timeout, then fails with `ErrTimeout`, and a join that succeeds later is
  left; while 16 joins have not returned, `Open` of another group fails
  with `ErrBusy`;
- `Close` of the endpoint leaves the groups its connections still hold
  before it closes the `Conn`, also when called from `OnTimeout` or
  `OnData`, and returns an error that matches `ErrTimeout` when the
  `Conn`'s `Close` did not return within the bound; the endpoint
  always closes the `Conn`, once a `JoinGroup` or `LeaveGroup` that
  outlasted the bound returned; the receiving
  goroutine ends on any error once the endpoint is closing, and
  `AbandonedRunning` counts it while it is left inside the `Conn`;
- `LocalAddr` and `SetMulticastInterface` are called once, by
  `NewEndpoint`.

### Fixed

- **implicit**: `Endpoint.Close` and `Shutdown` write the log entries
  queued while closing within their bound before they stop the
  endpoint's log lane; before, those entries were dropped and counted.

### Tests

`TestEndpointOnSuppliedConn`, `TestSuppliedConnWithoutMulticast`,
`TestMulticastConnJoinsOnce`, `TestLocalAddrOfAnyConn`,
`TestCloseLeavesGroupsOfMulticastConn`, `TestCloseOfConnWithOtherError`,
`TestMulticastConnRoutingNoDeadlock` (a `Conn` that holds a lock of its own
across `Consumes` in its read, which `JoinGroup` takes too),
`TestShutdownBoundedOnStuckConn` (a read that does not return at `Close`,
a `Close` and a write that hang) and `TestJoinGroupBoundedByCloseTimeout`
(against the endpoint as first proposed, these three deadlock or do not
return: the findings of the independent review of this release, Q24);
`TestCloseFromOnTimeoutClosesConn`, `TestCloseReportsStuckConnClose` and
`TestPendingJoinsBounded` (they fail against the first fix: the findings
of its independent gap check); `TestConnClosedAfterAbandonedJoin` (it
fails against the second: the finding of its gap check); `TestCloseEndsJoinWait`,
`TestLeaveGroupFailureLogged`, `TestJoinOnForeignInterfaceFails`,
`TestWaitOthersFromApplicationCode`, `TestAfterWait`, `TestOweCarriesCount`.

Thanks to MatthewReed303 for this release's contribution (#60).

---

## v0.17.0

**Date:** 2026-12-05
**Previous release:** v0.16.0

## Summary

A minor release on v0.16.0 that closes the remaining unbounded or
unaccounted paths of the CONC-R01 and CONC-R02 remediation (engineering
policy 1.10):

- The security events of connections that ended are reported from a
  queue of their own: a metrics hook that blocks delays none of them, and
  their losses are counted apart (`DroppedEvents`).
- `server.WithTLS` and `client.WithTLS` refuse a `tls.Config.Rand`, which
  crypto/tls reads after the handshake on the library's goroutines and on
  the caller of `Close`.
- The scanner sends its Forward_Close requests on goroutines of its IOs,
  all under one deadline, so `Close` and `Shutdown` run no client hook on
  their caller and stay within their bound.
- `Close` and `Shutdown` deliver a value that waits (`OnWrite`, `OnData`,
  `OnInput`, the server's UDP security events) within their bound and
  count what they discard past it.
- The client allows one abandoned connection attempt and one abandoned
  session reader of a `WithDialer` transport at a time, and `Close` from
  that transport's `Read` no longer waits for its own goroutine.
- `scanner.IOConfig.OnInput` reports the inputs superseded before each
  call.

Breaking in API and behaviour (docs/upgrading.md has code for each
change).

Consumers in the organisation (go.mod search of otfabric, 2026-12-05):
ethernetipctl (v0.11.0) and ethernetip-interop (`own/go-ethernetip`), both
pinning v0.16.0. Both set `scanner.IOConfig.OnInput`
(ethernetipctl `internal/eip/io.go`, ethernetip-interop
`own/go-ethernetip/main.go`) and need the added `missed` parameter in their
bumps. Neither sets a `tls.Config.Rand` or a server `WithTLS`.
ethernetipctl's `WithDialer` dialer wraps `net.Dialer` and returns its
`*net.TCPConn`, which honours its context and `Close`, so the new refusals
of the client do not apply to it. Neither reads `Abandoned`,
`DroppedEvents` or `DroppedReports`, nor sets `WithSecurityEvents`, so the
separate queue of connection-end security events changes nothing for them.

## Changes

### Breaking

- **scanner**: `IOConfig.OnInput` is `func(data []byte, run bool, missed
  uint64)` (was `func(data []byte, run bool)`). `missed` is the number of
  inputs that a later one replaced since the previous call; delivery stays
  latest-value, and `IO.Superseded()` stays the cumulative total. Who
  notices: every application that sets `OnInput`; it does not compile until
  the parameter is added.
- **server, client**: `WithTLS` refuses a configuration with a non-nil
  `Rand` (`ErrInvalidOption`); before, crypto/tls read it after the
  handshake for each record it wrote with some cipher suites (TLS 1.2 CBC),
  alerts and close_notify included, on the server's session goroutines and
  the client's reader, and on the caller of `Close` and `Shutdown`, with no
  bound. A server configuration returned by `GetConfigForClient` with a
  `Rand` now fails that handshake (`EventHandshakeFailed`). `WithTLS` uses
  a copy of the configuration, taken when the option is applied, and the
  server uses a copy of what `GetConfigForClient` returns: a change the
  application makes to its configuration afterwards no longer reaches the
  connections. Who notices: an application that sets `tls.Config.Rand`
  (leave it unset, and crypto/tls uses crypto/rand), and one that changes
  its `tls.Config` after `WithTLS` (pass the final configuration, or use
  `GetConfigForClient` on the server).
- **scanner**: `Close`, `Shutdown` and `IO.Close` send each Forward_Close on
  a goroutine of the IO, all at once, within min(ctx, `WithCloseTimeout`);
  past it the call is counted (`Abandoned`, `AbandonedRunning`) and
  canceled, and `IO.Close` returns an error naming the Forward_Close.
  Before, they were sent on the caller one after another, each bounded by
  ctx and the client's timeout only, and the client's request hooks ran on
  the caller. Who notices: a caller that relied on a slow target's
  Forward_Close finishing past the close timeout, and an application whose
  client metrics hooks block, which now sees `Abandoned` rise instead of a
  blocked `Close`.
- **server, implicit, scanner**: a value that waits behind a call in
  progress of `Assembly.OnWrite`, `implicit.Config.OnData` or
  `scanner.IOConfig.OnInput` when `Close` or `Shutdown` begins is delivered
  within the bound, and counted past it (`Assembly.Discarded`,
  `implicit.Stats.Discarded`, `IO.Discarded`). Before, it was dropped and
  not counted. Who notices: those callbacks may get one more call while
  `Close` runs.
- **server**: the UDP security events still queued at `Shutdown` are
  reported within the bound, and the rest, with any event made after
  `Shutdown`, are counted in `DroppedEvents`. Before, they were discarded
  and not counted. Who notices: a `WithSecurityEvents` consumer that sees
  events during `Shutdown`, or monitoring that expects `DroppedEvents` to
  stay unchanged at `Shutdown`.
- **server**: the security events of connections that ended
  (`EventCIPConnectionClosed`, and `EventConnectionClosed`,
  `EventConnectionRefused` and `EventHandshakeFailed` of a TCP connection
  that ended while the server serves) are reported from a queue of their
  own, with its own capacity (64), and their losses are counted in
  `DroppedEvents`. Before, they shared the report lane with
  `ServerMetrics.OnConnectionClosed` and `Metrics.OnDisconnect`: a metrics
  hook that blocked held them, a full lane dropped them, and
  `DroppedReports` counted them. `DroppedReports` now counts only the
  metrics and log reports. Each queue keeps its own order, but a
  connection's security event may be reported before or after its metrics
  hook, and `WithSecurityEvents` may now run at the same time as
  `ServerMetrics.OnConnectionClosed` or `Metrics.OnDisconnect`, on another
  goroutine. Who notices: monitoring that reads `DroppedReports` or
  `DroppedEvents`, a consumer that relied on the order of a security event
  and the metrics hook of the same connection, and one that shares state
  between them without synchronising it.
- **server**: an I/O connection timeout no longer raises `Abandoned` (of
  the server and of its I/O endpoint); before, each timeout counted one.
  Who notices: monitoring that reads `Abandoned`.
- **client**: while a connection attempt abandoned past its bound (a
  `WithDialer` `Dialer` or a TLS callback that ignores its context) has not
  returned, `Connect` and reconnects (`WithAutoReconnect`) fail at once
  with `ErrConnectFailed` and `ErrBusy` and dial nothing. Before, each
  attempt started a new dial, and abandoned dials could pile up. Who
  notices: an application whose transport ignores its context; a retry
  loop sees `ErrBusy` instead of another timeout.
- **client**: the reader of a `WithDialer` session that ended other than
  by `Close` is abandoned and counted (`Abandoned`, `AbandonedRunning` until
  its `Read` returns) when it is still inside the connection's `Read`
  100 ms after the connection's `Close`; `Connect` waits for it within its
  own context and fails with `ErrConnectFailed` and `ErrBusy` while it is
  abandoned. Before, each reconnect left one more reader inside `Read`,
  uncounted. Who notices: a `WithDialer` transport whose `Read` does not
  return once `Close` is called.
- **client**: `Close` called from a `WithDialer` connection's `Read`
  returns at once and counts the reader, its own goroutine, as abandoned;
  before, it waited for it until `WithCloseTimeout`. Who notices: code that
  calls `Close` from `Read`.

### Additions

- `server.Assembly.Discarded() uint64`, `implicit.Stats.Discarded`,
  `scanner.IO.Discarded() uint64`: values not delivered because the
  connection closed first.
- `implicit.EndpointStats.DroppedLogEntries`,
  `scanner.Scanner.DroppedLogEntries() uint64`: the log entries the
  endpoint's and the scanner's logging goroutines dropped.

### Fixes

- **scanner**: a reopen attempt that `Close` abandoned opens nothing once
  `Close` began; before, it could still open the I/O connection and the
  target's connection, then close them again outside the accounting.
- **client**: when a session is lost while the state handler still runs
  for an earlier change (for example `StateConnected`), `Metrics.OnDisconnect`
  now follows the report of the loss, as documented; before, it could run
  first, while the handler still reported the earlier change, and so also
  after a `Shutdown` that abandoned that handler had returned.

### Corrections to v0.16.0

The v0.16.0 summary said that no type calls application code on the caller
of `Close` or `Shutdown` past its bound, and that application-supplied
connections and TLS session caches are bounded. That did not hold for the
scanner's Forward_Close hooks, for `tls.Config.Rand`, or across repeated
abandoned `WithDialer` attempts and readers; v0.17.0 makes it hold. The
client `WithTLS` documentation ("after the handshake no application code
runs on the session's reader") and the server `Shutdown` documentation
("calls no application code on its caller") are corrected the same way.

### Tests

New regression and coverage tests, by package:

- **server**: `TestTLSApplicationRandNotUsedAfterHandshake`,
  `TestWithTLSRefusesRand`, `TestTLSConfigForClientWithRandFailsHandshake`,
  `TestShutdownAccountsForUDPEvents`, `TestEventsAfterCloseCounted`,
  `TestShutdownEventLaneFromConsumer`, `TestShutdownAccountsForPendingOnWrite`,
  `TestIOTimeoutIsNotAbandoned`, `TestBlockingHandlerHoldsItsSession`,
  `TestSecurityEventsNotHeldByMetrics`,
  `TestSecurityEventsNotHeldByServerMetrics`,
  `TestTLSConfigChangedAfterOptionNotUsed`,
  `TestTLSConfigForClientChangedAfterHandshakeNotUsed`,
  `TestTLSConfigForClientErrorPassedOn`.
- **implicit**: `TestEndpointLogDropsCounted`;
  `TestCloseWaitsForOnDataWithinBound` now expects the waiting value.
- **scanner**: `TestCloseRunsNoClientHookOnItsCaller`,
  `TestShutdownForwardClosesWithinOneBound`, `TestCloseDeliversWaitingInput`,
  `TestOnInputReportsMissed`, `TestClosedReopenOpensNothing`,
  `TestLogDropsCounted`.
- **client**: `TestTLSApplicationRandNotUsedAfterHandshake`,
  `TestAbandonedDialsBounded`, `TestReadersBoundedAcrossReconnects`,
  `TestCloseFromDialerConnReadNoSelfWait`,
  `TestReconnectWaitsForReaderWithinContext`,
  `TestTLSConfigChangedAfterOptionNotUsed`, `TestDisconnectFollowsLossReport`.
- **internal**: `TestAccountedLaneDrains`, `TestOverrunReported`; the
  module's tests now fail when a `Close` or `Shutdown` joins a goroutine
  in the library's own code for 1 s past its bound.

---

## v0.16.0

**Date:** 2026-12-05
**Previous release:** v0.15.3

## Summary

A minor release on v0.15.3 that bounds every wait for application code by
a bound the library owns, accounts for every application call it abandons,
and moves the last application code off the library's own goroutines
(engineering policy 1.10, CONC-R01 and CONC-R02):

- `Shutdown(ctx)` of the server, the I/O endpoint and connection, the
  scanner and the client waits for at most min(ctx, the close timeout),
  `context.Background()` included.
- The server writes its log entries on a logging goroutine of its own
  (bounded, dropped and counted); no type calls application code on the
  caller of `Close` or `Shutdown` past its bound.
- Every delivery and report goroutine (server reports and events, I/O
  `OnWrite`, `OnData`, `OnInput`, `IOMetrics`, UDP discovery decisions,
  the TCP-limit reporter) is waited for within the bound and counted in
  `Abandoned` past it; `AbandonedRunning` reports those still running.
- Application-supplied connections (`client.WithDialer`,
  `server.UseListeners`) and TLS session caches run in the accounting and
  are bounded.
- A `Close` called from application code is recognised without goroutine
  identity; it no longer waits for its own goroutine, which it counts.

Breaking in behaviour (docs/upgrading.md has code for each change).

Consumers in the organisation (go.mod search of otfabric, 2026-12-05):
ethernetipctl (v0.10.5, pins v0.15.3) and ethernetip-interop
(`own/go-ethernetip`, pins v0.15.3); the sast-triage probes pin older
versions and are not built against releases. ethernetipctl uses `server.WithLogger` and
`server.WithMetrics` in its adapter, `client.WithDialer` with a dialer that
returns the standard `*net.TCPConn` (unchanged path), the scanner and
`client.Close`; it calls no `Shutdown`, sets no state handler, TLS
configuration or `UseListeners`, and reads no `Abandoned`. Its tests are
run against v0.16.0 in its bump. ethernetip-interop closes its client with
`Close` and serves with `Listen` and `Serve`, without a logger, metrics,
security events or `UseListeners`; it needs no change.

The v0.14.0 release recorded no consumer assessment. The same search for
that release finds the same two consumers, which then used the scanner,
the client's `Close` and no `WithStateHandler` or `OnDecodeError`: they
needed no change.

## Changes

### Breaking

- **all types**: `Shutdown(ctx)` waits for at most min(ctx, the close
  timeout) (`WithCloseTimeout`, 5 s by default), not until ctx ends; past
  that it abandons and counts as `Close` does. Who notices: an application
  that gives `Shutdown` a longer context, or `context.Background()`, to
  wait for slow handlers. Raise `WithCloseTimeout` instead.
- **all types**: `Close` or `Shutdown` called from application code (a
  handler, a callback, a hook, a logger the library called) no longer
  waits for the goroutine it is called on: that goroutine is counted in
  `Abandoned`, and `Shutdown` returns an error matching
  `ethernetip.ErrClosed`. It is recognised by the frame of the library's
  one call into application code; a call it cannot recognise waits for
  its caller until the bound, then counts it. Who notices: code that
  checks `Abandoned() == 0` or a nil error after such a call.
- **all types**: no "shutdown abandoned application code" log entry any
  more; `Shutdown`'s error carries the number, and `Abandoned` and
  `AbandonedRunning` report it.
- **server**: log entries are written on a logging goroutine of the
  server's, one at a time, at most 256 waiting; those beyond, and those
  made after `Shutdown` closed it, are dropped and counted
  (`DroppedLogEntries`). Who notices: code that reads the logger right
  after the call that logs.
- **server**: `Close` and `Shutdown` wait within their bound for a call in
  progress on the report lane, the UDP events, the UDP discovery
  decisions, the TCP-limit reporter and the I/O `Assembly.OnWrite` lanes,
  and count it past the bound; before, they did not wait and did not
  count. A UDP discovery decision that returns after `Shutdown` is no
  longer reported.
- **server**: a `Close` or `Shutdown` called from a consumer of the report
  lane does not drain the reports still queued; they are dropped and
  counted (`DroppedReports`).
- **server**: the listener given to `UseListeners` and the connections it
  accepts are application code. Their methods (`Accept`, and a
  connection's `RemoteAddr`, `LocalAddr`, `Read`, `Write` and deadlines)
  run inside the accounting: `Close` and `Shutdown` wait for a call in
  progress within their bound and count it past it (`Abandoned`,
  `AbandonedRunning`), and a method that does not return normally ends
  its connection, logged, instead of the server's goroutine. The
  listener's and the connections' `Close` run on goroutines of the
  server's, never on the caller of `Shutdown` or `Disconnect`; a
  connection's `Close` due after `Shutdown` returned still runs and is
  counted at once. `Server.Addr` returns the listener's address as it was
  when `UseListeners` was called, and an address that is not a
  `*net.TCPAddr` is reported (events, metrics, logs) as a copy of its
  network and text, not as the application's value. Who notices: a
  listener whose connections block in `Read` or `Write` past their
  deadlines or `Close`, and code that type-asserts its own address type
  on `Peer.Remote` or a metrics hook's `net.Addr`.
- **implicit, scanner**: `Close` and `Shutdown` wait within their bound for
  an `OnData`, `OnInput` or `IOMetrics` call in progress and count it past
  the bound; before, they did not wait.
- **scanner**: `OnState(StateDisconnected)` of `IO.Close` and
  `Scanner.Close` runs on a goroutine of the IO, waited for within the
  bound, not on the caller of `Close`; it may arrive before the
  Forward_Close was sent. A `Close` called from `OnState` gets no nested
  `OnState` call.
- **client**: the state handler always runs on a goroutine of the
  client's: `Connect` and a request that saw the loss of the session may
  return before it ran.
- **client**: `Connect` waits for a `Dialer`, a connection method or a TLS
  callback that ignores its context until that context ends (capped by
  `WithTimeout`) plus 100 ms, then fails with `ErrConnectFailed` and
  `ErrTimeout`; the attempt is counted (`Abandoned`). `Close` during
  `Connect` cancels the attempt, and `Connect` fails with an error
  matching `ErrClosed`.
- **client**: a `WithDialer` connection that is not a `*net.TCPConn` is
  application code: its `Write` runs on a goroutine of the client's, a
  request waits for it until its write deadline plus 100 ms, and a `Write`
  past that is abandoned, counted, and ends the session. `LocalAddr` and
  `RemoteAddr` are read once, when it is dialled.
- **client**: a request waits for the session's write lock no longer than
  its own context.
- **client**: `WithTLS` refuses a configuration whose `Renegotiation` is
  not `tls.RenegotiateNever` (`ErrInvalidOption`). With a
  `ClientSessionCache`, `Put` runs on a goroutine of the client's, at most
  16 waiting (the rest dropped and counted, `DropStats.TLSSessionsDropped`),
  and `Config.Time` is not called after the handshake.
- **client**: `Close` sends its UnRegisterSession within half of its bound
  and at most 1 s; its `Metrics.OnPacketSent` runs on a goroutine of the
  client's.

### Additions

- `AbandonedRunning() uint64` on `server.Server`, `implicit.Endpoint`,
  `implicit.Connection`, `scanner.Scanner` and `client.Client`: the
  abandoned calls whose application code has not returned yet.
  `Abandoned()` stays cumulative.
- `server.Server.DroppedLogEntries() uint64`.
- `implicit.Connection.Shutdown(ctx) error`, `implicit.Connection.Abandoned()`.
- `implicit.EndpointStats.DropReportsDropped`,
  `client.DropStats.TLSSessionsDropped`.

### Fixes

- **all types**: no goroutine identity: `internal/goid` is removed.
- **implicit**: nothing is reported (`IOMetrics`, `OnIODropped`, fault log
  entries) after `Endpoint.Close` returned; what was not reported is
  counted.
- **scanner**: `Scanner.Shutdown(ctx)` closes its IOs within one bound,
  not one bound per IO; with a shared endpoint (`WithEndpoint`), the
  calls its IOs abandon are counted in `Scanner.Abandoned`.
- **implicit, scanner**: the failure of an `OnData`, `OnInput` or
  `IOMetrics` call that ended its goroutine is logged on a logging
  goroutine, so the application's logger never delays the next delivery.
- **client**: no state change is reported on a request's goroutine.

### Tests

New regression and coverage tests, by package:

- **go-ethernetip**: `TestNoGoroutineIdentity`.
- **server**: `TestShutdownWithoutDeadlineIsBounded`,
  `TestShutdownCountsWhatItAbandons`, `TestCloseRunsNoApplicationCodeOnItsCaller`,
  `TestCloseBoundedWhileLoggerBlocks`, `TestCloseWritesEarlierLogEntries`,
  `TestLoggerDelaysNoSession`, `TestReportConsumerCallsClose`,
  `TestApplicationConnectionBounded`, `TestApplicationConnectionServed`,
  `TestApplicationConnectionPanics`.
- **implicit**: `TestEndpointShutdownWithoutDeadlineIsBounded`,
  `TestConnectionShutdownBounded`, `TestEndpointCloseCountsAbandonedLaneCall`,
  `TestCloseWaitsForOnDataWithinBound` (was `TestCloseDoesNotWaitForOnData`),
  `TestCloseCountsOnDataOfTimedOutConnection`,
  `TestTimedOutConnectionLeavesAfterOnData`, `TestFailureLogDoesNotDelayDelivery`,
  `TestNoDropReportAfterClose`, `TestNoFaultEntryAfterClose`,
  `TestNoIOReportAfterClose`, `TestNothingDeliveredAfterClose`,
  `TestOnTimeoutCallsShutdown`, `TestShutdownRunsNoApplicationCodeOnItsCaller`.
- **scanner**: `TestScannerShutdownWithoutDeadlineIsBounded`,
  `TestScannerCloseBoundedWhileOnStateBlocks`,
  `TestScannerCloseCountsAbandonedOnInput`,
  `TestCloseCountsOnInputOfTimedOutConnection`,
  `TestFailureLogDoesNotDelayOnInput`, `TestNothingDeliveredAfterIOClose`,
  `TestReopenOnStateCallsShutdown`, `TestSharedEndpointAbandonsCountInScanner`,
  `TestShutdownClosesConnectionsWithinOneBound`,
  `TestShutdownRunsNoApplicationCodeOnItsCaller`.
- **client**: `TestShutdownWithoutDeadlineIsBounded`,
  `TestCloseRunsNoApplicationCodeOnItsCaller`,
  `TestConnectBoundedWhileDialerIgnoresContext`, `TestConnectHookCallsClose`,
  `TestDialerConnBounded`, `TestDialerConnMethodsDoNotReturnNormally`,
  `TestDialerConnWriteCallsClose`, `TestDialerConnWriteOverrun`,
  `TestDialerDoesNotReturnNormally`, `TestWriteLockWithinRequestDeadline`,
  `TestConnWriteLockWithinRequestDeadline`, `TestWriteLockSessionEnded`,
  `TestWriteFailureReportedOffCaller` (was
  `TestWriteFailureReportedOnCaller`), `TestStateChangesOffRequestGoroutine`,
  `TestRequestTooLarge`, `TestTLSRenegotiationRefused`, `TestTLSClockFrozen`,
  `TestSessionCachePutOffConnect`, `TestSessionPutsBounded`,
  `TestSessionPutsIdleClose`, `TestBoundedCallAfterClose`,
  `TestBoundedCallStoppedDuringGrace`, `TestCloseAfterShutdownCounted`,
  `TestAbandonedRunningFalls`.
- **internal**: `TestInside`, `TestInsideDeepStack`, `TestCallNotInlined`
  (appframe); `TestWaitFromApp`, `TestWaitFromAppWaitsForLibrary`,
  `TestAbandon`, `TestAbandonAfterWait`, `TestAbandonedRunning` (workers);
  `TestAccountedLane`, `TestAccountedLaneIdle` (latest); `TestLaneDrain`,
  `TestLaneDrainFromApplicationCode`, `TestLaneEveryLevel`, `TestLaneGoexit`,
  `TestLaneWritesOffTheCaller` (logx).
- Changed expectation: `TestCloseAbandonsReopen` (scanner) counts one
  goroutine in the armed dialer, as the client now runs its `Dialer` on a
  goroutine of its own.

### Documentation

- docs/upgrading.md: a v0.16.0 section with code, and code for the
  v0.13.0 to v0.15.0 changes.
- TESTING.md: the C1–C12 rows cover the new tests; C11 rows assert
  `Abandoned`.

---

## v0.15.3

**Date:** 2026-12-05
**Previous release:** v0.15.2

## Summary

A patch release: a server reports the end of a TCP connection on its
report lane, as it already did for connections that time out. No API
change; breaking in behaviour for code that depends on when, or whether,
these reports arrive (below).

Consumers in the organisation (go.mod search of otfabric, 2026-12-05):
ethernetipctl (pins v0.15.2) implements `Metrics.OnDisconnect` and
`ServerMetrics.OnConnectionClosed` in its adapter
(`internal/adapter/run.go:205` and `:230`) only to write a `disconnected` or `connection-closed` event to its
own bounded event queue. It does not order them against the next
connection or count them against `OnConnect`; its tests count `OnConnect`
only (`cmd/helper_test.go:172`). Its event stream may now show a peer's
`disconnected` after that peer's next `connected`. ethernetip-interop
(`own/go-ethernetip`, pins v0.15.2) sets no metrics and no security
events on its server. Neither needs a change.

## Changes

### Breaking

- **server**: while the server serves, the end of a TCP connection
  (`EventConnectionClosed`, `EventConnectionRefused`,
  `EventHandshakeFailed`, `Metrics.OnDisconnect`) and the reports of the
  Class 3 connections it closes (`EventCIPConnectionClosed`,
  `ServerMetrics.OnConnectionClosed`, their log entry) are made
  asynchronously on the server's report lane, one call at a time, instead
  of on the connection's own goroutine. They can arrive after the
  connection gave its TCP place back and after the server accepted a new
  connection, from the same peer too. At most 64 wait; those beyond are
  dropped and counted (`Server.DroppedReports`). Once `Shutdown` began,
  they are made on the connection's goroutine, within `Shutdown`'s bound,
  as before. Who notices: code that expects `OnDisconnect` or
  `EventConnectionClosed` before the next connection of the same peer is
  accepted (match security events by `SecurityEvent.Peer.Conn` rather
  than by order), and code that counts every end report, such as a gauge
  of open connections kept from `OnConnect` and `OnDisconnect` (read
  `DroppedReports`: a report counted there never comes).

### Tests

- **server**: `TestConnectionEndReportsBounded`.

---

## v0.15.2

**Date:** 2026-12-05
**Previous release:** v0.15.1

## Summary

A patch release: a server frees the output assembly of an exclusive owner
I/O connection in the same step as the connection leaves its connections,
and only the connection that owns an output assembly stores data in it. No
API change.

## Changes

### Fixes

- **server**: the output assembly of an exclusive owner I/O connection is
  freed together with the connection's registry entry, under the same
  lock, so that a Forward_Open that no longer finds the connection finds
  its output free; before, a Forward_Open made just after the connection
  ended could be refused with an ownership conflict (0x0106).
- **server**: data an I/O connection consumed is stored in its output
  assembly, and delivered to `OnWrite`, only while that connection owns
  the assembly.

### Tests

- **server**: `TestOutputFreedWithRegistryEntry`,
  `TestEndedConnectionWritesNothing` and `TestOwnerChangeKeepsStaleData`.

---

## v0.15.1

**Date:** 2026-12-05
**Previous release:** v0.15.0

## Summary

A patch release on v0.15.0: `Client.Close` and `Client.Shutdown` account
for the application code the client's report goroutines run for the
packets its session reads and drops, as they do for its state reports. No
API change.

## Changes

### Fixes

- **client**: `Close` and `Shutdown` wait, within their bound
  (`WithCloseTimeout`, the context of `Shutdown`), for a report of dropped
  packets in progress (the log entry, `Metrics.OnDecodeError`) and for a
  `Metrics.OnPacketReceived` call in progress; past the bound they count
  it (`Abandoned`), `Shutdown` returns an error that matches
  `ethernetip.ErrClosed` and ctx's error, and nothing is reported after
  it. Before, `Close` returned while such a call ran, without counting it.
- **client**: `Close` called from `Metrics.OnPacketReceived` returns at
  once; before, it waited for its own goroutine until its bound.

### Tests

- **client**: `TestCloseWaitsForDropReport`,
  `TestShutdownAbandonsDropReport` (replacing
  `TestCloseAbandonsDropReport`), `TestShutdownAbandonsPacketReport` and
  `TestNoReportAfterClose` (C11); `TestReaderHookCallsClose` (C4) bounds
  `Close` from `OnPacketReceived` at one second.
- **implicit**: `TestIOMetricsExit` lets `OnIOSent` end its goroutine before
  the datagrams it receives are reported, so that they do not share its
  batch.

### Documentation

- `Client.Shutdown`, `Client.Drops` and ARCHITECTURE.md; TESTING.md rows
  L10 and C11 of the client.

---

## v0.15.0

**Date:** 2026-12-05
**Previous release:** v0.14.0

## Summary

A minor release on v0.14.0 that moves the remaining application code off
the library's shared goroutines (engineering policy CONC-R01 and
CONC-R02): the reports of connections that end on a timer or watchdog of
the server, `IOMetrics`, the client's session reader, the implicit
connections' `OnData` and production, the scanner's reopening goroutine,
and the logging of socket errors on the cyclic goroutines. It adds
`Client.Shutdown(ctx)` with a bounded `Client.Close`.

Breaking for applications that use `implicit` directly (`Config.Produce`
is replaced by `Connection.SetProduced`; `Config.OnData` takes the number
of datagrams it missed) and, in behaviour, for clients whose `Close` waited
for their application code without a bound (docs/upgrading.md).

Consumers in the organisation: ethernetipctl (pins v0.12.0) uses
`implicit.Config.OnData` only in a test helper (`cmd/io_test.go`), which
takes the third parameter when it moves to v0.15.0; its other uses of the
client and the scanner need no change. ethernetip-interop
(`own/go-ethernetip`, pins v0.12.0) closes its client with `Close`, which
is now bounded, and needs no change.

## Changes

### Breaking

- **implicit**: `Config.Produce` is removed. A connection sends the data
  last given to `Connection.SetProduced` (`ProduceSize` octets, with run
  or idle), `ProduceSize` zero octets with run before the first; no
  application code runs at production. `Stats.Repeated` counts the
  productions without new data since the previous one.
- **implicit**: `Config.OnData` is `func(data []byte, run bool, missed
  uint64)` and is called from a mailbox of the connection's on a
  goroutine of its own, never on the receiving goroutine: data that a
  newer datagram replaced before delivery is not delivered, `missed`
  reports how many since the previous call, and `Stats.Overwritten` counts
  them all. `Connection.Close` and `Endpoint.Close` no longer wait for an
  `OnData` call in progress; nothing is delivered after it.
- **client**: `Close` is `Shutdown` bounded by `WithCloseTimeout` (5 s by
  default). The session's reader runs no application code: the packets it
  reads are reported to `Metrics.OnPacketReceived` by a goroutine of the
  client's, from a ring of 1024 (those beyond are counted,
  `DropStats.ReportsDropped`), and the end of a session (the "session
  lost" log entry, the state handler, `Metrics.OnDisconnect`) and
  `Close`'s own reports (`StateDisconnected`, a refused UnRegisterSession)
  run on goroutines of the client's that `Close` waits for within its
  bound and, past it, counts (`Abandoned`). Before, `Close` waited for the
  session's reader, and the application code it ran, without a bound.

### Additions

- **client**: `Client.Shutdown(ctx)`, `Client.Abandoned`,
  `WithCloseTimeout`, `DefaultCloseTimeout` and `DropStats.ReportsDropped`.
- **server**: `Server.DroppedReports`.
- **implicit**: `Connection.SetProduced`, `Stats.Overwritten`,
  `Stats.Repeated`, and `EndpointStats.IOReportsDropped`,
  `ReceiveErrors` and `SendErrors`.

### Fixes

- **server**: the report of a connection that ends on a goroutine of the
  server (a Class 3 connection's inactivity timer, an I/O connection's watchdog, the
  listen-only connections a multicast production's owner ends) — the log
  entry, `SecurityEvents` and `ServerMetrics.OnConnectionClosed` — is made
  on a report goroutine of the server: at most one goroutine runs this
  application code, whatever the number of connections that end, 64
  reports wait, and those beyond are counted (`Server.DroppedReports`).
  Before, each such goroutine ran its report itself.
- **implicit, server, scanner**: `IOMetrics.OnIOSent` and `OnIOReceived`
  are called on a goroutine of the endpoint's, one call per datagram, in order, never
  on the receiving goroutine every connection of an endpoint shares or on
  a connection's production goroutine (shared by every listener of a
  multicast production); at most 1024 datagrams wait, and those beyond are
  counted (`implicit.EndpointStats.IOReportsDropped`).
- **server**: `Shutdown` makes the reports of the connections it ends, and
  of those that timed out before, on its report goroutine until its
  context ends, never on its caller; those still waiting then are counted
  (`DroppedReports`), and one in progress is counted until it returns.
  Before, `Shutdown` ran them on its caller without a bound.
- **scanner**: `OnState` and the log entry of a failed reopen attempt, on
  the reopening goroutine of a connection, are counted as application
  code: `Close` and `Shutdown` wait for them within their bound and past
  it count them (`Abandoned`) and report nothing after them; `Close`
  called from that `OnState` does not wait for itself. Before, they ran
  outside the count, and could run after `Shutdown` returned.
- **implicit**: socket errors of the cyclic goroutines (a read that fails,
  a datagram not sent) are counted (`EndpointStats.ReceiveErrors`,
  `SendErrors`) and logged at Debug level by a goroutine of the
  endpoint's, one entry per kind for those since the previous entry
  ("I/O receive errors", "I/O datagrams not sent"); the receiving
  goroutine pauses a millisecond only after 64 failed reads in a row.
  Before, each error was logged on the receiving or production goroutine,
  and each failed read paused the receiving goroutine.
- **all packages**: application code that panics is logged with its panic
  value rendered by type, without calling a `String` or `Error` method of
  the application's; strings, numbers, and errors of the runtime, of
  `errors.New` and of `fmt.Errorf` keep their text.

### Tests

- **server**: `TestClass3TimeoutReportsBounded`,
  `TestIOTimeoutReportsBounded`, `TestOrphanReportsBounded` (C1),
  `TestTimeoutReportsOverflow` (C5), `TestBlockedOnIOSentKeepsProduction`
  (C1) and `TestShutdownBoundedByCloseReports` (C11).
- **implicit**: `TestIOReceivedHookBlocks`, `TestIOSentHookBlocks` (C1),
  `TestIOReportsBounded` (C5), `TestIOReportAllocations` (C12),
  `TestIOHookCallsClose` (C4), `TestCloseAbandonsIOHook` (C11);
  `TestBlockedOnDataKeepsConnections` (C1, C5), `TestSetProduced`,
  `TestSendFailureLoggerBlocks`, `TestReceiveErrorsLoggedOffReceiver`
  (C1, C5), `TestFaultReportAllocations` (C12), `TestCloseFromOnData`
  (C4), `TestCloseDoesNotWaitForOnData` (C11); the tests of `Produce` as
  application code are removed with it.
- **scanner**: `TestBlockedIOMetricsTimesOutNothing` (C1),
  `TestShutdownAbandonsReopenOnState`, `TestCloseWaitsForReopenOnState`
  (C11) and `TestReopenOnStateCallsClose` (C4).
- **client**: `TestBlockedPacketHookKeepsReplies` (C1, C11),
  `TestCloseWaitsForLossReport`, `TestShutdownAbandonsLossReport` (C11),
  `TestLossHandlerCallsClose` (C4), `TestPacketReportsBounded` (C5) and
  `TestPacketReportAllocations` (C12).
- **internal/callback**: `TestValue`.

### Documentation

- `Metrics.OnPacketReceived`, `ethernetip.IOMetrics`,
  `ServerMetrics.OnConnectionClosed`, `server.WithSecurityEvents`,
  `client.WithStateHandler`, `implicit.Config`, `scanner.IOConfig.OnState`
  and the `Close` and `Shutdown` methods describe where their application
  code runs.
- ARCHITECTURE.md, API.md, OBSERVABILITY.md, docs/IMPLICIT.md,
  docs/LIMITATIONS.md and docs/upgrading.md; TESTING.md rows L10, L15 and
  C1 to C12 of every type.

---

## v0.14.0

**Date:** 2026-12-04
**Previous release:** v0.13.0

## Summary

A minor release on v0.13.0 with further fixes of engineering policy 1.8
(CONC-R01 and CONC-R02: application code outside internal locks and off
shared goroutines, with bounded impact; failure semantics), from the gap
assessment in otfabric/engineering `audit/reviews/policy-1.8/go-ethernetip.md`.

- Closed: ENIP-3 for the server, the I/O endpoint and its connections,
  and the scanner (every `Close` waited for application code without a
  bound, and there was no `Shutdown(ctx)`), ENIP-9 (`Client.Connect` held
  a lock across the `Dialer`, TLS callbacks, metrics, security events, the
  state handler and the logger),
  ENIP-10 (callbacks ran after `Close` returned, on goroutines no `Close`
  accounted for), ENIP-11 (late results on Class 3 connections) and
  ENIP-12 (the application's logger was not isolated, and an application
  listener was called under the server's lock), and ENIP-13 (callback
  contracts and the C rows: TESTING.md now has a C table per type, with
  its n/a reasons and what no test covers yet).
- Closed: GHSA-2f5f-phj9-7crf, completely. v0.13.0 moved the Authorizer's
  decisions on UDP discovery requests off the UDP socket and bounded them
  to 32 in progress; that bound was global, so one sender whose decisions
  stalled could hold all 32 and leave every other peer's discovery
  unanswered. One sender (an IPv4 address, or an IPv6 /64) now holds at
  most 4 of them. UDP source addresses can be forged: the share binds
  senders that do not forge theirs, and the 32 still bound the rest.
- Mitigated, not closed: ENIP-6 (b). The client's session reader no longer
  calls `Metrics.OnDecodeError` or logs per dropped packet: drops are
  counted (`Client.Drops`) and reported off the reader, coalesced.
  `Metrics.OnPacketReceived` still runs on the reader for every packet;
  its documentation says so and shows a hook that does not block.
- Mitigated, not closed: `IOMetrics.OnIOSent` and `OnIOReceived` run on the
  cyclic goroutines (documented, as in v0.13.0).
- Mitigated, not closed: the scanner's `OnState` on a connection's own
  goroutines is not waited for by `Close` (documented since v0.8.0); once
  the connection is closed, those goroutines report nothing more.
- Open: the client's part of ENIP-3 and ENIP-6: `Client.Close` still
  waits for the session's reader while it runs `OnPacketReceived`
  (documented as a hook that must count and return); the client has no
  `Shutdown`. The repository stays on policy 1.7: this release claims no
  policy 1.8 compliance.

Shutdown accounts, past its bound, a goroutine as abandoned while it runs
application code, which for a server request is the call into the
object (`Object.ServeCIP`, the built-in objects included, whose own code
is bounded), and for a scanner's reopen attempt the client's code it
calls (`Connect`, its `Dialer`, Forward_Open).

Exported identifiers are added and none is removed or changed. `Close` of
the server, the I/O endpoint and connection, and the scanner is bounded
(5 s by default); the client's state handler is told of `StateConnecting`
after the attempt, not before it; `OnDecodeError` for packets the
client's reader drops is called off the reader, coalesced (Breaking,
docs/upgrading.md); and one UDP sender holds at most 4 of the server's 32
Authorizer decisions on discovery requests in progress
(docs/upgrading.md).

## Changes

### Breaking

- **server, implicit, scanner**: `Close` no longer waits without a bound
  for application code in progress. `Server.Close`, `Endpoint.Close`,
  `Connection.Close`, `Scanner.Close` and `IO.Close` wait for it until
  `WithCloseTimeout` (5 s by default; for the scanner also its context)
  and then stop waiting for the goroutines inside application code: a
  request handler, `Object.ServeCIP`, the Authorizer, a TLS handshake and
  its callbacks, an application listener's `Accept`, `Produce`, `OnData`,
  `OnTimeout`, `IOMetrics`, a scanner's reopen attempt in the client's
  code. The library's own goroutines are still joined. What is abandoned
  is counted (`Abandoned`) and logged at Warn level, what it returns is
  not used (no reply is sent, a decision refuses, a handshake fails, a
  `Produce`'s data is not sent, a connection a reopen attempt opens is
  closed again), and no application code starts on those goroutines once
  `Close` returned. Before, `Close` waited until the code returned, and a
  handler that did not return kept `Close`, and a deployment's restart,
  from completing. Closes ENIP-3 for these types.
- **client**: `Connect` is single-flight. While one attempt is in
  progress, other calls of `Connect`, and requests reconnecting with
  `WithAutoReconnect`, wait for it within their own context (bounded by
  `WithTimeout`) and return its result; before, they waited on a lock
  that ignored their context, as long as a `Dialer` or TLS callback took.
  No lock is held while the attempt calls application code. The state
  handler is called once the attempt ended, on the goroutine that made
  it, with `StateConnecting` and then `StateConnected` or
  `StateDisconnected`: before, `StateConnecting` was reported before the
  dial. The session's reader runs before `StateConnected` is reported,
  so a request sent from the state handler is answered; before, it waited
  its full timeout. State changes are reported one at a time, in the order
  they happened: a session lost at once is reported after
  `StateConnected`, and a `Close` during an attempt is reported by the
  attempt after `StateConnecting`. The state handler may call the client,
  `Connect` included. Closes ENIP-9.
- **client**: the session's reader counts the packets it drops (of
  another session, malformed SendUnitData, for an unknown connection,
  replies without a pending request) and no longer reports each one: a
  goroutine of the client logs one entry per reason with the count since
  its previous report (Warn for packets of another session and malformed
  SendUnitData, Debug for the others, as before) and calls
  `Metrics.OnDecodeError` once for the malformed packets among them, with
  the latest error. Before, the reader called `OnDecodeError` and the
  logger for every such packet, at a rate the peer chose, and a slow one
  delayed every reply of the session. `Close` does not wait for a report in
  progress, and nothing is reported after it. Mitigates ENIP-6 (b).

### Additions

- **server**: `Server.Shutdown(ctx)`, `Server.Abandoned`,
  `WithCloseTimeout` and `DefaultCloseTimeout`. `Shutdown` returns an
  error that matches `ethernetip.ErrClosed` and the context's error when
  it abandoned application code.
- **implicit**: `Endpoint.Shutdown(ctx)`, `Endpoint.Abandoned`,
  `WithCloseTimeout` and `DefaultCloseTimeout`.
- **scanner**: `Scanner.Shutdown(ctx)`, `Scanner.Abandoned`,
  `WithCloseTimeout` and `DefaultCloseTimeout`.
- **client**: `DropStats` and `Client.Drops`: the packets the session's
  reader dropped, per reason, and the drops reported together with others
  (`ReportsCoalesced`).
- **server**: `LimitDiscoveryDecisionsPerSender`, `DiscoveryRefusals` and
  `Server.DiscoveryRefusals`: the UDP discovery requests not answered
  because of a limit, per limit.

### Fixes

- **all packages**: an entry for which the application's logger panics
  (or a logged value panics while it is formatted) is dropped, and the
  library goes on. Before, such a panic ended the process, also when it
  happened while the library logged a handler that did not return
  normally. A call of `runtime.Goexit` in the logger still ends the
  goroutine, as in any callback. Closes ENIP-12 with the next item.
- **server**: the application's listener given to `UseListeners` is
  closed, when the server refuses it, and asked for its address by
  `Server.Addr`, without the server's lock: a listener whose methods call
  the server no longer deadlocks.
- **server**: a request handler that returns after its Class 3 connection
  timed out or was closed sends no reply on that connection, and a Class 3
  Forward_Open whose session ended while it was decided opens no
  connection (general status 0x01, connection failure; the security
  event's `Err` matches `ethernetip.ErrConnectionLost`). Before, the
  reply was sent, and the connection stayed until its inactivity timer.
  Closes ENIP-11.
- **implicit**: `Endpoint.Close` and `Connection.Close`, called while
  `OnTimeout` of a connection that timed out runs, wait for it to return,
  as they wait for `Produce`; called from `OnTimeout` they return. Before,
  they returned at once and `OnTimeout` could run after them, on a
  goroutine neither accounted for. Closes ENIP-10 with the next item.
- **server**: the report of a Class 3 connection's timeout (security
  events, `ServerMetrics.OnConnectionClosed`, logging) no longer starts
  once `Server.Close` began closing the connections; one in progress is
  not waited for, as documented for `Close`, and is counted until it
  returns.
- **server**: one sender holds at most 4 of the 32 Authorizer decisions on
  UDP discovery requests in progress: its IPv4 address (an IPv4-mapped
  IPv6 address counts as it) or the /64 of its IPv6 address. A request
  beyond its share is not answered and is reported as an `EventLimit` of
  `LimitDiscoveryDecisionsPerSender`. The refusals of every UDP discovery
  limit are counted (`Server.DiscoveryRefusals`) and logged at Warn level,
  coalesced, by a goroutine of the server, not by the UDP socket's. Before,
  one sender could hold all 32 decisions, and the other senders were not
  answered while its decisions ran. Closes GHSA-2f5f-phj9-7crf with the
  v0.13.0 fix.

### Tests

- **server**: `TestUDPSenderShare` (one sender with stalled decisions holds
  4), `TestUDPSenderShareLeavesOthers` (another sender is answered),
  `TestUDPDecisionBudget` (now eight senders fill the 32 places and a ninth
  is refused), `TestUDPSenderShareIPv6Prefix` (an IPv6 /64 is one sender)
  and `TestUDPRefusalsLoggedOffSocket` (C1: the refusals are logged off the
  UDP socket). Each fails on 6960260.
- **server, implicit, scanner**: `TestCloseAbandonsHandler`,
  `TestCloseAbandonsListenerAccept`, `TestCloseAbandonsTLSHandshake`,
  `TestCloseAbandonsCallback`, `TestCloseAbandonsReopen` and
  `TestCloseAbandonsOwnEndpointCallback` (C11, C7: past the bound `Close`
  and `Shutdown` return, what is abandoned is counted and the only
  goroutine left, and its result is not used: a connection an abandoned
  `Accept` returns is closed, an abandoned TLS handshake is not served);
  the two "waits for" tests, `TestCloseWaitsForHandler` and
  `TestCloseWaitsForCallback`, are C11 tests within the bound
  (`WithCloseTimeout`), and nothing is abandoned there.
- **internal/workers**: the accounting of goroutines and application code
  (100 % coverage).
- **client**: `TestConnectWaitersBounded` (C1, C3: a `Dialer` that ignores
  its context holds only its own attempt), `TestConnectWaiterGetsFailure`,
  `TestStateHandlerCallsConnect` (C2), `TestStateHandlerRequestAtConnected`
  (C3), `TestStateOrderAtImmediateLoss` (C8) and `TestCloseDuringConnect`.
- **client**: `TestDecodeErrorHookBlocks` (C1, C5), `TestDecodeErrorHookCallsClose`
  (C4) and `TestCloseAbandonsDropReport` (C11); `TestConnDroppedReplies`,
  `TestDecodeErrorHookExits` and `TestMetricsDoNotReturnNormally` wait for
  the report off the reader.
- **server**, **e2e**: a test server with a UDP socket tries an ephemeral
  TCP port, a free UDP number and a random number in turn
  (`testenv.ExplicitPort`), not consecutive numbers that Windows may
  exclude.
- **internal/logx**: `TestLoggerPanics` (C10: every entry path, the
  structured, formatted and context-aware ones and `DebugEnabled`).
- **server**: `TestLoggerPanicsServer` (C10: with a logger that panics, the
  server answers, survives a handler that panics, and closes),
  `TestListenerCallsServer` (C2); `TestClass3LateReply` and
  `TestClass3OpenAfterDisconnect` (C7), `TestClass3TimeoutReportAtClose`
  (C11). The first four fail on v0.13.0.
- **implicit**: `TestCloseWaitsForOnTimeout` (C11; fails on v0.13.0),
  `TestOnTimeoutCallsClose` (C4).

### Documentation

- TESTING.md: the C table per type (C1 to C12, n/a reasons, and what no
  test covers yet); row L15 (`Shutdown`) and L10. Closes ENIP-13.
- **client**: `Connect` and `WithStateHandler` describe the single-flight
  attempt, when the state handler is called, and that it may call the
  client; TESTING.md rows L5, L9 and L11.
- `Metrics.OnPacketReceived` says that it runs on the client's session
  reader and shows a hook that does not block; `Metrics.OnDecodeError`
  says when it is called off the reader. TESTING.md rows L10 to L12.
- `ethernetip.Logger`, `server.UseListeners`, OBSERVABILITY.md and
  `implicit.Connection.Close`, `server.Server.Close`; TESTING.md (rows L7,
  L9 and L10, failure semantics).
- **server**: `WithAuthorizer`, SECURITY.md, docs/LIMITATIONS.md and
  OBSERVABILITY.md describe the sender's share of UDP discovery decisions,
  that UDP source addresses can be forged (the share binds senders that do
  not forge theirs, the global bound the rest), and the refusals' counts
  and log entries; TESTING.md rows L12, C1 and C5.

---

## v0.13.0

**Date:** 2026-12-04
**Previous release:** v0.12.0

## Summary

A minor release on v0.12.0 with the fixes of engineering policy 1.8
(CONC-R01 and CONC-R02: application code outside internal locks and off
shared goroutines, with bounded impact), from the gap assessment in
otfabric/engineering `audit/reviews/policy-1.8/go-ethernetip.md`, and
three security fixes.

- Closed: ENIP-1 (implicit I/O data callbacks ran on the I/O endpoint's
  receiving goroutine, which every connection shares), ENIP-2,
  GHSA-7hv6-7q96-x928 (reports of the TCP connection limit), ENIP-4
  (`logix.TagServer.CheckRead` ran under the tag database's read lock),
  ENIP-5 (a client metrics hook ran under the session's write lock),
  ENIP-6 (a) (`Client.Close` from code the session's reader runs waited
  for that reader; transitional, by goroutine identity), ENIP-7,
  GHSA-2f5f-phj9-7crf (the Authorizer and security events of UDP
  discovery ran on the server's one UDP goroutine), and ENIP-8,
  GHSA-xqrx-qj65-2v79 (`IOMetrics.OnIODropped` ran on the I/O endpoint's
  receiving goroutine for every dropped datagram).
- Mitigated, not closed: `IOMetrics.OnIOSent` and `OnIOReceived` still run
  on the cyclic goroutines; their documentation now says so and shows a
  hook that does not block.
- Open: ENIP-3, the rest of ENIP-6, and ENIP-9 to ENIP-13. The repository
  stays on policy 1.7: this release claims no policy 1.8 compliance.

Exported identifiers are added and none is removed or changed (gorelease:
compatible). `CheckRead`, `Assembly.OnWrite` for I/O data,
`IOConfig.OnInput`, the server's UDP discovery callbacks, the reports of
the TCP connection limit and `OnIODropped` change their documented
execution (Breaking, docs/upgrading.md).

## Changes

### Breaking

- **logix**: `TagServer.CheckRead` is called without the database's lock,
  as `CheckWrite` is, not with it locked for reading. It may call the
  TagServer's methods (`Get`, `Set` included), writes and `Set` from other
  goroutines go on while it runs, and the read it allows is served with
  the tag's data as it is after the check. A success returned after the
  server closed or the request's connection ended serves nothing: the
  request is answered with general status 0x10 (device state conflict).
  The check holds only the session of the request it is asked for: a
  check that waits for an access-control service no longer stops the
  reads and writes of other sessions or the application's `Set`. Closes
  ENIP-4.
- **server, scanner**: `Assembly.OnWrite` for I/O data and
  `IOConfig.OnInput` are no longer called on the I/O endpoint's receiving
  goroutine. The receiving goroutine stores the data (`Assembly.Data` and
  `Run`, `IO.Input`) and signals a delivery goroutine of the assembly or
  connection, which calls the application with the latest data. Data
  that arrives while earlier data waits for delivery replaces it: the
  earlier data is not delivered, and is counted (`Superseded`). A slow
  callback therefore no longer times out its own or any other connection
  of the endpoint; it sees fewer values, as EtherNet/IP's latest-value
  delivery allows. `Server.Close`, `Scanner.Close` and `IO.Close` do not
  wait for such a call in progress, on any goroutine: it is counted until
  it returns, and nothing is delivered after it. When it calls
  `runtime.Goexit`, a new delivery goroutine goes on. `OnWrite` for
  Set_Attribute_Single and configuration data is unchanged (synchronous,
  on the request's session). The cyclic engine is unchanged: no executor
  and no per-datagram scheduling; the receiving goroutine only copies and
  signals, without allocating, and nothing changes without a callback.
  `implicit.Config.OnData` stays on the receiving goroutine and is
  documented as an engine hook that copies and returns. Closes ENIP-1.
- **server**: a TCP connection refused at `LimitTCPConnections` is closed,
  and no longer counts for the server, before it is reported. At most one
  report of that limit is in flight: connections refused while it runs
  are counted, and the next report carries their number
  (`SecurityEvent.Count`, new) and the address of the latest. Before,
  each refused connection was reported on its own goroutine, which
  `Server.Close` waited for. `Server.Close` does not wait for a report in
  progress, and nothing is reported once the server is closing. Closes
  ENIP-2 (GHSA-7hv6-7q96-x928).
- **server**: the UDP socket's goroutine runs no application code. The
  Authorizer's decision on a UDP discovery request runs on a goroutine of
  its own, at most 32 at a time: a request that finds 32 in progress is
  not answered and is reported as `LimitDiscoveryDecisions` (new). The
  security events of the UDP socket (malformed datagrams, discovery
  limits) are reported on a goroutine of their own, at most 64 waiting;
  those beyond are dropped and counted (`Server.DroppedEvents`, new). A
  decision or event consumer that blocks therefore delays no other UDP
  request. `Server.Close` does not wait for a decision or an event call
  in progress: each is counted until it returns, and an allow returned
  after Close answers nothing (`ErrDecisionEnded`). `Server.Close` called
  from either returns. The Authorizer may now be called for several UDP
  discovery requests at once, as it already is for TCP connections.
  Closes ENIP-7 (GHSA-2f5f-phj9-7crf).
- **implicit, server, scanner**: `IOMetrics.OnIODropped` is no longer
  called on the I/O endpoint's receiving goroutine. The receiving
  goroutine counts the drop per reason and signals a goroutine of the
  endpoint (the delivery lane of ENIP-1), without blocking or allocating;
  that goroutine calls `OnIODropped` once per reason with drops since its
  previous call, with the address of the latest. Drops reported together
  are counted in `EndpointStats.DropReportsCoalesced` (new);
  `Endpoint.Stats` and `Connection.Stats` count every drop, as before. An
  `OnIODropped` that blocks therefore no longer delays the I/O of any
  connection; it delays only the next `OnIODropped` calls.
  `Endpoint.Close`, and the server's and scanner's `Close`, do not wait
  for an `OnIODropped` call in progress. No executor is added to the
  cyclic path: the receiving goroutine does what it did, with a counter
  and a signal in place of the call. Closes ENIP-8 (GHSA-xqrx-qj65-2v79).

Consumers (engineering `audit/dependency-graph.md`): ethernetipctl's
adapter sets a `CheckRead` that reads a map built before the server
starts, which needs no lock; ethernetip-interop's own adapter sets none.
ethernetipctl's adapter emits an event per I/O `OnWrite` and echoes the
data to an input assembly, and its `io` command samples each `OnInput`
into a bounded queue; ethernetip-interop's own adapter echoes outputs to
inputs, and its client records the first `OnInput`. Each keeps working
with the latest value; ethernetipctl's events and samples then leave out
superseded values, which `Superseded` counts (its sampler is quick, so
this happens only when the receiving side is starved). Neither sets
`WithAuthorizer` or `WithSecurityEvents`, and ethernetipctl's adapter
metrics implement no `IOMetrics` (ethernetipctl ce22091,
`internal/adapter/run.go`). No change is needed in lockstep.

### Additions

- **server**: `Assembly.Superseded()`, the I/O writes `OnWrite` was not
  called for because later data replaced them; `Server.DroppedEvents()`,
  the security events of the UDP socket that were dropped because 64 were
  waiting; `LimitDiscoveryDecisions`, the UDP discovery decisions in
  progress; `SecurityEvent.Count`, the number of TCP connections a report
  of `LimitTCPConnections` covers.
- **scanner**: `IO.Superseded()`, the inputs `OnInput` was not called for
  because a later input replaced them.
- **implicit**: `EndpointStats.DropReportsCoalesced`, the dropped
  datagrams `OnIODropped` reported together with others of the same
  reason.

### Fixes

- **client**: `Metrics.OnPacketSent` is called after the session's write
  lock is released, as on the server. `Client.Close` called from it no
  longer waits for ever, a request sent from it (with a turn free,
  `WithMaxPending`) no longer waits for ever, and a slow hook delays only
  the request whose packet was written, which still holds its turn: other
  writers of the session and `Close` go on. The documented contract
  ("called after an encapsulation packet was written") is unchanged.
  Closes ENIP-5.
- **client**: `Client.Close` called from application code the session's
  reader runs (a metrics hook such as `OnPacketReceived`, the logger) no
  longer waits for that reader, which ends once that code returns. The
  reader records its goroutine identifier at each start
  (`internal/goid`), as `Server.Close` already does for session
  goroutines. This is transitional: the target design accounts hook
  executions instead of identifying goroutines. Closes ENIP-6 (a).
- **ethernetip**: the `Metrics` documentation no longer suggests a send on
  a buffered channel, which blocks once the channel is full. It shows a
  send in a `select` with a `default` case that counts what it drops, and
  says what blocks when a hook blocks. `IOMetrics` says which of its
  methods run on the cyclic goroutines (`OnIOSent`, `OnIOReceived`).

### Tests

- client: `TestOnPacketSentCallsClose` (C4), `TestOnPacketSentSendsRequest`
  (C2), `TestOnPacketSentBlocks` (C1), `TestReaderHookCallsClose` (C4).
- logix: `TestTagServerCheckReadBlocks` (C1),
  `TestTagServerCheckReadCallsTagServer` (C2, C3),
  `TestTagServerCheckReadLateAllow` (C7); `TestTagServerHooksFail` (C10)
  now also shows that a `CheckRead` that panics or calls `runtime.Goexit`
  holds no lock.
- server: `TestIOWriteDoesNotWaitForOnWrite` (C1, C5),
  `TestCloseAbandonsIOOnWrite` (C4, C11: the abandoned call is the only
  goroutine left, then none), `TestIOWriteAllocations` (C12: no
  allocation per I/O write, with or without `OnWrite`);
  `TestCallbackExitsIO` and `TestIOOnWriteDoesNotReturnNormally` (C10)
  now run on the delivery goroutine.
- scanner: `TestBlockedOnWriteTimesOutNothing` (C1, C5: a blocked target
  `OnWrite` times out neither its connection nor another one for three
  connection timeouts), `TestInputDoesNotWaitForOnInput` (C1, C5, C12),
  `TestScannerCloseAbandonsOnInput` (C4, C11), which replaces
  `TestScannerCloseWaitsForOnInput`.
- internal/latest: the delivery lane, with C1, C4, C5, C10, C11 and C12
  tests at 100% coverage. internal/testenv: `Abandoned`, which tells an
  abandoned application callback apart from a leaked library worker.
- server: `TestTCPLimitReportBounded` (C5), `TestTCPLimitReportAbandonedAtClose`
  (C11: the abandoned report is the only goroutine left, then none);
  `TestUDPDecisionBlocks` (C1), `TestUDPCallbackCallsClose` (C4),
  `TestUDPDecisionBudget` (C5), `TestUDPEventsBounded` (C5, C8: the exact
  number dropped), `TestUDPDecisionAbandonedAtClose` (C7, C11: the
  abandoned decision is the only goroutine left, its late allow answers
  nothing, then none is left), `TestUDPDecisionExits` and
  `TestUDPEventsExit` (C10).
- implicit: `TestDropHookBlocks` (C1, C5: an established connection
  receives its data for ten of its timeouts while `OnIODropped` blocks;
  the drops meanwhile are counted and coalesced), `TestDropAllocations`
  (C12: a drop allocates nothing more with `IOMetrics` than without),
  `TestDropHookCallsClose` (C4), `TestCloseAbandonsDropHook` (C11);
  `TestIOMetricsDoNotReturnNormally` and `TestIOMetricsExit` (C10) now
  cover `OnIODropped` on its own goroutine.

### Documentation

- docs/upgrading.md (new): what to check when moving to v0.13.0;
  docs/LOGIX.md and the `CheckRead` documentation; TESTING.md, rows L9,
  L10, L11 and L12; API.md, ARCHITECTURE.md, docs/IMPLICIT.md and
  docs/OBJECTS.md for the delivery of I/O data; SECURITY.md and
  docs/LIMITATIONS.md for the UDP discovery decisions; the `Metrics` and
  `IOMetrics` documentation and OBSERVABILITY.md for metrics hooks that
  must not block.

---

## v0.12.0

**Date:** 2026-11-30
**Previous release:** v0.11.0

## Summary

A minor release on v0.11.0 for EtherNet/IP over TLS (TCP 2221, the
transport of CIP Security): the client now reports a failed TLS handshake
as a typed fact and exposes the target's verified certificate, the server
keys its handshake failures by connection and no longer serves plain
encapsulation on UDP 2221 (registered for DTLS), and the TLS transport is
tested against OpenSSL in both roles and against Wireshark's dissector.
DTLS and the CIP Security objects are still not implemented
(docs/STANDARDS.md says why).

## Changes

### Additions

- **client**: `EventHandshakeFailed`, a `SecurityEventKind` of
  `WithSecurityEvents`: the TLS handshake of a connection the client
  dialed failed (`Connect`, `Dial`, a reconnection); `Err` is the
  handshake's error, which the caller also gets wrapped in
  `ErrConnectFailed`, and nothing else was sent on the connection.
- **client**: `Client.TLS()` returns a copy of the session's
  `tls.ConnectionState` (nil without TLS or a session): the target's
  certificate is verified when `VerifiedChains` is not empty, claimed with
  `InsecureSkipVerify`.

### Behaviour changes

- **server**: with `WithTLS`, `Listen` and `ListenAndServe` open no UDP
  socket on the TLS port. IANA registers UDP 2221 for EtherNet/IP over
  DTLS, and Wireshark dissects it as DTLS; the server answered plain
  ListIdentity and ListServices datagrams there. ListIdentity is served
  over the TLS connection; an application that wants plain discovery over
  UDP passes its own socket (for example on 44818) to `UseListeners`.
  `Server.UDPAddr` is nil with `WithTLS` after `Listen`.
- **server**: `EventHandshakeFailed` carries `Peer.Conn`, the number of
  the connection whose handshake failed, besides its address.

### Tests

- `e2e`: mutual TLS 1.2 and 1.3, the decisions admitting by the client's
  verified certificate, the client's view of the server's certificate,
  and handshake failures as facts on both sides.
- `interop/tlspeers` (build tag `interop`): the server against OpenSSL's
  `s_client` with a client certificate, the client against OpenSSL's
  `s_server` requiring one, and a session decrypted and decoded as
  EtherNet/IP and CIP by tshark on TCP 2221, for TLS 1.2 and 1.3. The
  interop workflow installs tshark and requires the tools
  (`ETHERNETIP_REQUIRE_TLS_PEERS`).

### Documentation

- SECURITY.md: what each side learns of the other over TLS and how
  (verified or claimed), handshake failures, the UDP side of 2221;
  docs/STANDARDS.md: the IANA and Wireshark registrations of 2221 and what
  is public about the CIP Security objects; docs/LIMITATIONS.md,
  INTEROPERABILITY.md, docs/FEATURE-STATUS.md, OBSERVABILITY.md, API.md,
  TESTING.md.

---

## v0.11.0

**Date:** 2026-11-30
**Previous release:** v0.10.0

## Summary

A minor release on v0.10.0: the client's local allow-list, which covered
the CIP services it sends, now also covers the encapsulation commands
(`client.WithAllowedCommands`) and the connections a Forward_Open opens
(`client.WithAllowedConnections`), and every refusal is a typed error and a
typed fact (`client.RefusedError`, `client.WithSecurityEvents`). Exported
identifiers are only added; nothing changes without the new options.

## Changes

### Additions

- **client**: `WithAllowedCommands(...encap.Command)` restricts the
  encapsulation commands a client sends (RegisterSession,
  UnRegisterSession, ListIdentity, ListServices, ListInterfaces,
  SendRRData, SendUnitData; another command is an invalid option). A
  refused RegisterSession fails `Connect`, `Dial` and every
  auto-reconnection before anything is dialed (the error also matches
  `ErrConnectFailed`); a refused UnRegisterSession makes `Close` close the
  TCP connection without it; the other commands fail their calls before
  anything is written.
- **client**: `WithAllowedConnections(...cip.Path)` restricts the
  connections the client opens with Forward_Open or Large_Forward_Open
  (Class 3, the scanner's I/O connections, any carried by `Do`, `DoRoute`
  or `Conn.Do`) to those whose connection path has the same logical and
  symbolic segments as one listed; the route, the electronic key, network
  and data segments are not compared. It is checked once per Forward_Open:
  the cyclic I/O path is unchanged and checks nothing per datagram.
- **client**: `RefusedError` (`List`, `Command`, `Service`, `Path`, `Err`)
  and `AllowList` (`ListCommands`, `ListServices`, `ListConnections`): the
  error of every refusal of the three lists, matching `ErrRefused`.
  `WithAllowedServices` refusals are now `*RefusedError` too, with the same
  text and still matching `ErrRefused` and the decode error of a carrier.
- **client**: `WithSecurityEvents(func(SecurityEvent))`,
  `SecurityEvent` (`Kind`, `Target`, `Session`, `ConnID`, `Err`),
  `SecurityEventKind` (`EventRefused`): each refusal as a typed fact on the
  goroutine that tried to send, keyed by the target, the session handle and
  the Class 3 connection ID.
- **ci**: the release workflow uses `go-package-release.yml` v3.9.0.

### Documentation

- SECURITY.md lists the three originator-side allow-lists, what each
  checks and how it refuses; docs/LIMITATIONS.md what they do not cover
  (UDP discovery, Forward_Close, each I/O datagram) and why the cyclic path
  is decided at Forward_Open; OBSERVABILITY.md the client's security event;
  API.md and ERRORS.md the new identifiers.

---

## v0.10.0

**Date:** 2026-11-30
**Previous release:** v0.9.0

## Summary

A minor release on v0.9.0 for engineering policy 1.7 (SEC-R02, OBS-R02):
the server asks an application-defined decision before every operation
(`server.WithAuthorizer`) and reports typed security events
(`server.WithSecurityEvents`); application code that ends a library
goroutine with `runtime.Goexit` no longer leaves sessions, connections or
readers behind. Exported identifiers are only added; none is removed or
changed. Three orderings and one context change behaviour (Breaking).

## Changes

### Breaking

- **server**: the context of a request handler, of a `logix.TagServer`
  check and of the Authorizer is now canceled when the request's TCP
  connection ends, not only when the server closes. A handler that passes
  it on stops when its originator is gone.
- **logix**: a `TagServer.CheckWrite` that takes a write after that
  context was canceled no longer applies it: the request is answered with
  0x10 (device state conflict).
- **scanner**: `IO.Close` reports `StateDisconnected` after its
  Forward_Close, not before it.
- **client**: when the session is lost, the state handler is called after
  the requests in progress failed, not before.

Consumers (engineering `audit/dependency-graph.md`): ethernetipctl
(v0.6.0) and ethernetip-interop's own adapter (v0.5.0) use
`Assembly.OnWrite` and `TagServer.OnWrite` only, which return normally,
and neither waits on a handler context, `CheckWrite`, `IO.Close` state
ordering or the client's state handler: no change is needed in lockstep.

### Additions

- **server**: `WithAuthorizer(Authorizer)` asks the application before a
  TCP connection is served, a session registered, a discovery request
  answered (TCP and UDP), every explicit CIP request (on its own, on a
  Class 3 connection, or carried by a Multiple Service Packet or an
  Unconnected_Send: `Operation.Via`) and every Forward_Open,
  Large_Forward_Open and Forward_Close. `Operation` describes each with
  copies of its data; `ConnectionRequest` gives a Forward_Open's class,
  `Ownership` (explicit, exclusive owner, input-only, listen-only),
  assemblies, configuration data, RPIs and multicast. A refusal is
  answered with general status 0x0F (privilege violation), with the triad
  for the Connection Manager's services, encapsulation status 0x0002 for
  RegisterSession, 0x0001 for TCP discovery, no answer for UDP discovery,
  and a closed connection for a TCP connection; `RefusalError` selects
  another. A panic, a `runtime.Goexit` and an allow returned after the
  connection ended or the server closed (`ErrDecisionEnded`) refuse. A
  Connection Manager service the application replaced with `HandleService`
  is decided as a request (`OpRequest`), since the server opens or closes
  nothing for it.
- **server**: `Peer` (connection number, address, session handle, TLS
  state, `Verified`), `PeerOf(ctx)` and `Request.Peer`: who an operation
  comes from, labelled by how it is known.
- **server**: `WithSecurityEvents` and `SecurityEvent`,
  `SecurityEventKind`, `Limit`: typed facts of connections, handshakes,
  sessions, decisions, malformed input, limits, Forward_Open refusals,
  CIP connections and goroutines ended by application code, keyed by the
  connection number and the packet number, each at a documented stage.
- **server**: `Server.Disconnect(conn)` ends a TCP connection and its
  session; `Server.CloseConnection(otConnID)` closes one CIP connection;
  `Server.IOStats(otConnID)` returns the counters of one I/O connection.
- **implicit**: `Endpoint.Stats` (`EndpointStats`: datagrams malformed or
  for no connection), and the drop reasons as constants
  (`DropMalformed`, `DropUnknownConnection`, `DropWrongSource`,
  `DropWrongSize`, `DropOldSequence`, the strings of before).
- **client**: `WithAllowedServices` restricts the CIP services a client
  sends, carried ones included; another is refused before anything is
  sent, with an error matching `ErrRefused`.
- **root**: `ErrRefused` and `ErrCallbackExited`.

### Fixes

- **server**: application code that calls `runtime.Goexit` on a
  session's goroutine (a handler, a metrics hook) left the session
  registered, its TCP connection open and its Class 3 connections open,
  and later requests unanswered. The session's cleanup is deferred, and a
  new goroutine serves the connection on; the packet in hand is not
  answered.
- **server**: a configuration `Assembly.OnWrite` that called
  `runtime.Goexit` during a Forward_Open left the connection registered
  and owning its output. It is removed.
- **server**: a connection-closed hook that ended its goroutine while
  several connections closed (a session's Class 3 connections, `Close`, a
  multicast production's listeners) left the others open. They close.
- **implicit**: `runtime.Goexit` in `OnData` or an `IOMetrics` hook ended
  the endpoint's only receiving goroutine, so every I/O connection timed
  out; in `Produce` or `OnIOSent` it stopped the connection's production
  and its watchdog. A new goroutine takes over in both.
- **client**: `runtime.Goexit` in a hook of the session's reader left the
  requests in progress to time out, the state connected and `Close`
  blocked; in the state handler at `Dial` the reader never started; in
  `OnConnect` the TCP connection was not closed. The reader goes on (the
  reply in hand is lost), and the connection is closed.
- **scanner**: `runtime.Goexit` in `OnState` at a timeout stopped the
  reconnection or the end of the connection, during a reconnect attempt it
  ended reconnection, and in `Open` it left the connection out of the
  scanner. They go on.
- **all packages**: a call of `runtime.Goexit` is logged with the value
  "runtime.Goexit" (it was "<nil>").
- **docs**: `ServerMetrics.OnConnectionOpened` is called before the
  Forward_Open reply is written, `OnConnectionClosed` gives
  `ErrConnectionLost` and `ErrClosed` too, and the server's
  `OnDisconnect` gives nil when the peer closed the connection; the
  documents said otherwise or less.
- **implicit**: handing a datagram to its connections allocates once
  instead of twice.

### Documentation

- The repository follows engineering policy 1.7 (`.otfabric/policy.yaml`,
  the docs workflow at v1.7.0).
- SECURITY.md describes each decision point (when it is asked, its input,
  its refusal, what it grants), the identity kinds and the client's
  allow-list; docs/LIMITATIONS.md what is not decided and why (the cyclic
  I/O path is decided at its Forward_Open); OBSERVABILITY.md the security
  events, their stages and keys; ERRORS.md and API.md the new identifiers;
  the API reference (docs/api) is regenerated.

### Tests

- `TestAuthorizerRefusesEverything`: with everything refused, then
  connections, then sessions allowed: every encapsulation command of the
  16-bit range, every service 0x00-0x7F on every class and instance the
  server has and on a symbol path, a valid Forward_Open of each kind
  (plain, large, within an Unconnected_Send) and the services carried by
  a Multiple Service Packet and an Unconnected_Send reach no handler,
  attribute, reset, assembly or connection.
- `TestAuthorizerConnectedAndClose`, `TestAuthorizerConnectedConnectionServices`,
  `TestAuthorizerOperations`, `TestAuthorizerRefusalError`: Class 3
  requests, Forward_Open and Forward_Close on a connection and routed,
  what each operation describes (and that changing it changes nothing),
  the answers a `RefusalError` selects.
- `TestAuthorizerFailures`, `TestAuthorizerConnectionFailures`,
  `TestAuthorizerUDPDiscovery`: a panic and a `runtime.Goexit` in each
  decision refuse, and the connection or the UDP socket goes on.
- `TestAuthorizerLateAllow`, `logix.TestTagServerCheckWriteLateAllow`:
  an allow after `Disconnect` or `Close` takes no effect.
- `TestAuthorizerBlocks`, `TestAuthorizerSessionTableFilled`,
  `TestAuthorizerConnectionRefusedMetrics`: a blocking decision holds its
  connection only; limits apply after an allow.
- `TestSecurityEvents`, `TestSecurityEventsTLS`, `TestSecurityEventsPanic`,
  `TestDisconnectAndCloseConnection`, `TestIOStatsWhileOpening`: the events
  of real exchanges with their keys, TLS identity, an observer that panics,
  ending grants.
- `TestCallbackExitsServer`, `TestCallbackExitsServerReset`,
  `TestCallbackExitsClass3`, `TestCallbackExitsConfiguration`,
  `TestCallbackExitsIO`, `TestCallbackExitsAfterDisconnect`,
  `TestMetricsExit`, `TestConnectionClosedHookExits`: `runtime.Goexit` in
  every server callback and metrics hook.
- `implicit`: `TestOnDataExits`, `TestProduceExits`, `TestOnTimeoutExits`,
  `TestIOMetricsExit`, `TestEndpointStats`; `client`:
  `TestReaderHookExits`, `TestDecodeErrorHookExits`,
  `TestStateHandlerExitsAtConnect`, `TestStateHandlerExitsAtLoss`,
  `TestConnectHookExits`, `TestRequestHooksExit`,
  `TestDisconnectHookExits`, `TestAllowedServices`,
  `TestAllowedServicesMalformed`; `scanner`: `TestOnInputExits`,
  `TestOnStateExitsAtOpen`, `TestOnStateExitsAtTimeout`,
  `TestOnStateExitsWhileReconnecting`, `TestOnStateExitsAtReconnected`,
  `TestReopenExitsWhileClosing`; `logix`: `TestTagServerHooksFail`;
  `internal/callback`: `TestDoGoexit`.
- `TestUnsetExplicitPathAllocations`, `TestUnsetImplicitPathAllocations`:
  with nothing configured, a SendRRData Get_Attribute_Single allocates 12
  times (14 with the race detector), as at v0.9.0, and a Class 1
  datagram once (twice at v0.9.0), with go1.27.4.
- `TestAuthorizerEndToEnd` (e2e): an operator and a viewer over loopback
  with the client, the scanner and the logix client.

---

## v0.9.0

**Date:** 2026-11-20
**Previous release:** v0.8.3

## Summary

A minor release on v0.8.3: three exported identifiers are added
(`scanner.IOConfig.MulticastInterface`, `logix.TagServer.CheckRead`,
`logix.TagServer.CheckWrite`); none is removed or changed. Thanks to
MatthewReed303, who contributed the three changes
(otfabric/go-ethernetip#35, #36 and #37).

## Changes

### Additions

- **scanner**: `IOConfig.MulticastInterface` is the interface a
  connection joins its multicast group on, whatever its endpoint's own
  (`WithMulticastInterface`, the bound address, or the system's choice).
  Scanners that share one endpoint (`WithEndpoint`, UDP 2222 for every
  target) can then consume multicast inputs of targets on different
  networks, each joined on the interface facing its target. Nil keeps the
  endpoint's choice, as before.
- **logix**: `TagServer.CheckRead` and `TagServer.CheckWrite` let the
  application decide, per tag, whether a read or a write is served, and
  answer a refusal with a general status of its choice, by name and by
  instance, for the fragmented services and Read-Modify-Write.
  `CheckWrite` is given the whole value the write would leave and runs
  without the database's lock (it may forward the write to a device);
  reads meanwhile see the old value. A taken write is applied to the tag
  as it is then: the elements it addresses are stored whole, and a
  Read-Modify-Write modifies the current value. A refused write leaves the
  tag as it was and calls no `OnWrite`.

### Fixes

- **logix**: `ParseTag`, and so `Read`, `Write`, `WriteBit` and
  `ReadMany`, accept the tags Logix gives I/O modules: one controller-scoped
  symbol whose parts are separated by colons (`Local:1:I.Data[0]`,
  `Remote:2:C`, `Rack:O`). They were refused as invalid names, though the
  tag list (`ListTags`) returns them. `TagServer.AddTag` and
  `AddStructTag` accept them too. A program-scoped tag, or a member, is
  still a plain name. Not verified against a controller (no recording or
  interop peer has module tags).
- **implicit**: multicast memberships are counted per group and
  interface. Two connections consuming the same group address on
  different interfaces (targets on different networks can use the same
  group) shared one membership, joined on the first connection's
  interface, and the second's data never arrived.

### Tests

- `TestParseTag`, `TestParseTagErrors`: module tag names, and the forms
  that stay refused (an empty part, a program's tag, a member).
- `TestTagServerModuleTag`: a module tag is written and read by its name.
- `TestIOMulticastInterfacePerConnection` (e2e): a scanner whose endpoint
  joins on the system's choice receives the multicast inputs joined on the
  loopback interface its connection names.
- `TestMulticastGroupPerInterface`: one group on two interfaces is two
  memberships, each left by its own connections.
- `TestTagServerCheckRead`, `TestTagServerCheckWrite`,
  `TestTagServerCheckWriteKeepsWhatChangedMeanwhile`,
  `TestTagServerCheckWriteConcurrent`: the checks by name, by instance,
  fragmented and Read-Modify-Write; refusals; reads while a write is
  checked.
- `TestTagServerCheckWriteReadModifyWriteConcurrent`,
  `TestTagServerCheckWriteStoresWholeElements`: two Read-Modify-Writes
  checked at once both take effect; a taken write never leaves a mix of
  its octets and those stored meanwhile.

---

## v0.8.3

**Date:** 2026-11-16
**Previous release:** v0.8.2

## Summary

A patch release on v0.8.2. No exported identifier is added, removed or
changed.

## Changes

### Fixes

- **scanner**: `Open` reports `ErrNotConnected` when the client's session
  ends between the Forward_Open reply and the opening of the I/O
  connection. It returned `ErrInvalidOption` ("production without an
  interval or destination"), an error about the configuration, for what
  is a lost connection: the target's address, taken from the session, was
  gone. The Forward_Close is still tried, as on the other failures after
  a Forward_Open. The chaos test of `e2e` met this as a connection killed
  at that moment.

### Tests

- `TestOpenSessionEndedAfterForwardOpen`: a session that has ended after
  the reply gives `ErrNotConnected`, not `ErrInvalidOption`, and one
  Forward_Close request.

---

## v0.8.2

**Date:** 2026-11-16
**Previous release:** v0.8.1

## Summary

A patch release on v0.8.1 that moves the interop suite to
ethernetip-interop v0.8.2. No library change: no exported identifier is
added, removed or changed.

## Changes

### Tests

- The interop suite is tested against ethernetip-interop v0.8.2: cB-Sigma's
  enip v0.2.1 (fixes cB-Sigma/enip#1–#8), EIPScanner's adapter with the
  configuration instance segment always in the Class 1 path, OpENer master
  v2.3-592 (`fb90c99`), pylogix 1.1.7 and new base images; all thirteen
  images pinned by their new digests.
- Run: 221 pass, 0 fail, 160 N/A, 2 skipped, as with v0.8.1; every
  reference passes the same cases.
- The cB-Sigma Class 1 I/O case (its originator against go-ethernetip's
  target) stays N/A: enip v0.2.1 sends no Forward_Close for an I/O
  connection; fixed upstream after v0.2.1 (cB-Sigma/enip#9).

---

## v0.8.1

**Date:** 2026-11-15
**Previous release:** v0.8.0

## Summary

A patch release on v0.8.0. No exported identifier is added, removed or
changed.

## Changes

### Fixes

- **eds**: `GenerateGo` writes `GenerateOptions.Source` into the header
  comment as the other text of an EDS file is written into comments:
  control characters, invalid UTF-8 and the byte order mark become spaces.
  A source name with a line break made the header end early, so the
  output did not format (an error) or held the rest of the name as code.
  The header is now always the first line.

### Tests

- `TestGenerateSourceKeepsHeaderOneLine`: source names with LF, CR LF,
  an escape sequence, U+2028, a backtick, invalid UTF-8 and `*/` give a
  one-line header and the same file after it as a plain name.

---

## v0.8.0

**Date:** 2026-11-14
**Previous release:** v0.7.1

## Summary

A minor release on v0.7.1. Application code the library calls (a handler,
a callback, a metrics hook, a state handler) that does not return normally
is stopped at the library's boundary and logged at Error level with its
stack, and the process keeps running; a request whose handler it was is
answered with general status 0x10. `implicit.Config.Produce`, `OnData`,
`OnInput` and the server's request handlers may call `Close` of the
object that calls them; a `Close` on another goroutine still waits for
them. New `IOConfig` fields and Logix client options
lower, raise or disable the scanner's floors on the O->T actual packet
interval and the bounds of `ListTags` and `Template`; their defaults are
the values of v0.7.1. No exported identifier is removed or changed.

## Changes

### Breaking

- **all packages**: application code that does not return normally is
  logged at Error level ("application code did not return normally", with
  the fields `callback`, `value` and `stack`), and the library goes on:
  - **server**: the request of a handler (`Object.ServeCIP`,
    `SymbolHandler.ServeSymbol`, a `ServiceFunc`, an `Attribute` function,
    the reset handler, `Assembly.OnWrite` for Set_Attribute_Single,
    `logix.TagServer.OnWrite`) is answered with 0x10 (device state
    conflict), within a Multiple Service Packet that service only, and the
    session goes on. A Forward_Open whose configuration data's
    `Assembly.OnWrite` does not return normally is refused with 0x10 and
    opens no connection; the data stays written. For I/O data, the
    connection goes on.
  - **implicit**: a `Produce` call sends nothing at that interval; after
    `OnData` the endpoint goes on with the next datagram; after `OnTimeout`
    the connection is closed, as after any timeout.
  - **scanner**: after `OnInput` the connection goes on; after `OnState`
    the state change stands.
  - **client**: after the state handler the state change stands.
  - **metrics**: after a hook of the client, the server or an I/O
    endpoint, what the library sends and answers does not change.

### Fixes

- **implicit, scanner, server**: `Close` called from a callback that runs
  on a goroutine it waits for returns: `Connection.Close` and
  `Endpoint.Close` from `Produce`, `Endpoint.Close` from `OnData`,
  `Scanner.Close` with the scanner's own endpoint from `OnInput`,
  `Server.Close` from a request's handler. In v0.7.1 these calls did not
  return. Such a `Close` does not wait for the goroutine it is called on,
  which ends when the callback returns, and waits for every other one, as
  a `Close` on another goroutine does. What a `Produce` call that called
  `Close` returns is not sent. The goroutines that run these callbacks
  record their identifier when they start (`internal/goid`), and `Close`
  compares it with the goroutine it runs on.

### Additions

- **scanner**: `IOConfig.OTAPIDivisor` and `IOConfig.MinOTAPI` set the two
  floors on the O->T actual packet interval of a Forward_Open reply: the
  O->T RPI divided by `OTAPIDivisor` (default 4), and `MinOTAPI` (default
  100 µs, or the RPI when that is shorter). Zero keeps the default, a
  positive value replaces it and a negative value disables that floor; an
  O->T interval of 0 is refused in any case.
- **logix**: `WithMaxTagListReplies`, `WithMaxTagListData` and
  `WithMaxTemplateReplies` set the bounds of `ListTags` (65536 replies,
  16 MiB of them) and `Template` (65536 Read Template replies for one
  definition); a value below 1 keeps the default.

### Tests

- One test per call site of application code that does not return
  normally, in the `callbacks_test.go` of `server`, `implicit`, `scanner`
  and `client`, in `logix/tagserver_test.go` and in `internal/callback`
  (TESTING.md lists them).
- Row L10 of the lifecycle matrix: `TestCloseFromProduceAndOnData`,
  `TestOnInputCallsScannerClose` and `TestHandlerCallsClose`; and that
  a `Close` on another goroutine, or from a callback for the other
  goroutines, waits for a callback in progress: `TestCloseWaitsForCallback`
  (implicit), `TestScannerCloseWaitsForOnInput`, `TestCloseWaitsForHandler`
  (server), with `testenv.Blocking`, which observes the `Close` waiting.
  `internal/goid` has its own tests.
- Boundary tables for the new fields and options: `TestOTAPIFloor`,
  `TestReplyAPIFloors`, `TestListAndTemplateBoundDefaults`,
  `TestListTagsRepliesOption`, `TestListTagsDataOption`,
  `TestTemplateRepliesOption`. The defaults stay those of v0.7.1
  (`TestMinOTAPI`, `TestReplyAPIs`, `TestListTagsReplyLimit`,
  `TestTemplateReplyLimit`).
- **client**: `TestConnWriteFailureBoundedByContext` ends the request by
  its context in every run, and `TestConnWriteFailureAfterRequestTaken`
  covers a failed write whose request is no longer the connection's
  pending one: both sides of that branch of `Conn.do` are covered.
- **server**: `TestDelayedDiscoveryBound` failed in one run in about
  1000: the delay of a ListIdentity reply is drawn at random up to the
  maximum the request asks for, and a draw of zero is answered at once,
  outside the bound the test checks. The test now sets the server's
  generator so that its requests draw a delay.
- TESTING.md gives the figure of `BenchmarkConsume` for v0.8.0.

### Documentation

- The doc comments of the callbacks, of the `Close` methods and of the new
  fields and options.
- API.md, ARCHITECTURE.md (the goroutines `Close` waits for,
  `internal/callback` and `internal/goid`), ERRORS.md (the 0x10 answers),
  OBSERVABILITY.md (the Error entry), SECURITY.md, TESTING.md,
  docs/LIMITATIONS.md, docs/IMPLICIT.md, docs/LOGIX.md, docs/OBJECTS.md,
  docs/api.

---

## v0.7.1

**Date:** 2026-11-14
**Previous release:** v0.7.0

## Summary

A patch release on v0.7.0. The scanner also refuses a Forward_Open reply
whose O->T connection ID is 0; `Close` works from `OnState` callbacks,
with requests in flight and while `Open` waits for its reply; reopen
delays have equal jitter. The server's inactivity timeout set to 0 at run
time holds for open sessions, and the EDS parser bounds sections and
fields. TESTING.md gains the lifecycle contract matrix, with leak checks,
allocation-budget tests and fuzz targets. No exported identifier changes.

## Changes

### Fixes

- **server**: an inactivity timeout set to 0 at run time (TCP/IP Interface
  attribute 13) clears the read deadline of the open sessions; "zero
  disables it" now holds for them too.
- **scanner**: a Forward_Open reply whose O->T connection ID is 0 is
  refused with `ErrProtocol`, and the connection is closed at the target
  with Forward_Close, as for the actual packet intervals v0.7.0 checks.
- **scanner**: an `OnState` handler may call `IO.Close` or
  `Scanner.Close`, with `Reconnect` set too, and the call returns. The
  documentation of `OnState` states the goroutine it runs on and what it
  may call; once an IO is closed, its own goroutines report no further
  state.
- **scanner**: the reopen delays of `Reconnect` have equal jitter: each
  wait is drawn from [d/2, d], d doubling from `MinDelay` up to `MaxDelay`
  without wrapping, the first d at most `MaxDelay`.
- **scanner**: a `Scanner.Close` while `Open` waits for the Forward_Open
  reply leaves nothing running: `Open` closes what it opened and returns
  `ErrClosed`. Of concurrent `IO.Close` calls, one closes the connection.
- **client**: `Conn.Close` fails the request in flight on the connection
  with `ErrClosed` at once (it ended with `ErrTimeout` after the client's
  timeout), and a request whose write fails returns within its context.
  A request in flight when `Client.Close` runs fails with `ErrClosed`, as
  `Close` documents, also when its write fails during the close.
- **client**: a `Dialer` that returns neither a connection nor an error
  fails `Connect` with `ErrConnectFailed`.
- **eds**: `Parse` refuses a file of more than 16384 sections or 1048576
  fields in all, in addition to the limits on size, entries and fields per
  entry; the files in `eds/testdata` use well under a hundredth of each.

### Tests

- TESTING.md "Lifecycle contracts": rows L1 to L16 for the client, its
  connections, the server, the scanner, its I/O connections, the I/O
  endpoint and its connections, with tests for concurrent `Close`,
  `Close` during a read and during a write, callbacks that call methods
  and `Close`, and `Open` racing `Close`.
- Goroutine leak checks after the tests of `client`, `server`, `implicit`
  and `scanner` (`internal/testenv`).
- Allocation-budget tests for the decoders of `cip`, `encap` and
  `implicit`, for `eds.Parse` at its limits and for the server's handling
  of requests whose reply exceeds its budget. What a call allocates is
  averaged over many calls, as `testing.AllocsPerRun` counts, with no
  other goroutine of the module running, against a budget derived from
  what the code must hold.
- Fuzz targets for `cip.DecodeForwardOpenReply`, `DecodeForwardCloseReply`
  and `DecodeConnectionFailure`; `make fuzz` runs every fuzz target it
  finds.
- `BenchmarkConsume` feeds datagrams that are each newer than the last,
  so that it measures the receive path up to the callback; TESTING.md
  gives its new figure and the machine it was measured on.
- Nightly, `fuzz.yml` runs the tests of `cip`, `encap`, `implicit`,
  `logix` and `eds` with `GOARCH=386`.

### Documentation

- The lifetime of the data passed to `Attribute.Set`, `ServiceFunc`,
  `Object.ServeCIP` and `SymbolHandler`: valid until the call returns.
- `WithInactivityTimeout` says that attribute 13 changes it at run time;
  `Client.Close` says that it waits for a write in progress, at most the
  client's timeout.
- TESTING.md, SECURITY.md, docs/LIMITATIONS.md, docs/IMPLICIT.md,
  docs/EDS.md, ARCHITECTURE.md (the fuzz targets are those TESTING.md
  lists), docs/FEATURE-STATUS.md, docs/api.

---

## v0.7.0

**Date:** 2026-11-14
**Previous release:** v0.6.0

## Summary

Tighter bounds and lifecycles in the server, the scanner, the Logix client
and emulation, and the EDS package. The server frees the place of a
connection whose TLS handshake fails, stops building a reply as soon as it
exceeds what the packet or connection can carry, and no longer leaves a
multicast producer running when a Forward_Close arrives during the
Forward_Open. The scanner checks the actual packet intervals of a
Forward_Open reply. The Logix client bounds the tag list and template
reads like the fragmented read. EDS files with several spellings of one
number give one entry, and Validate runs in linear time. The public API is
unchanged.

## Changes

### Fixes

- **server**: a connection whose TLS handshake fails frees its place under
  the TCP connection limit (2 × `WithMaxSessions` + 16); before, it held it
  until `Close`.
- **server**: Multiple Service Packet, Get_Attribute_List and
  Get_Attributes_All stop with 0x11 (reply data too large) as soon as the
  reply exceeds what the encapsulation packet or the Class 3 connection can
  carry, instead of building the whole reply first. Replies that fit are
  unchanged.
- **server**: a Forward_Close that arrives while a multicast Forward_Open
  is handled no longer leaves a multicast producer running (the
  Forward_Open is answered 0x31C); the change-of-state producer set is
  updated together with the connection's close.
- **server**: a connection opened while the server closes is refused
  (0x31C), and the Class 3 inactivity timer always stops with its
  connection.
- **server**: delayed ListIdentity replies (`WithDiscoveryDelay`) still
  waiting at `Close` are dropped; none is sent after `Close` returns.
- **implicit**: `Endpoint.Close` also closes connections that only
  produce, as documented.
- **scanner**: `Open` refuses a Forward_Open reply with a T->O actual
  packet interval of 0 or an O->T actual packet interval below a quarter of
  the requested RPI (and below 100 µs), with `ErrProtocol`, and closes that
  connection again.
- **scanner**: O->T data of a point-to-point connection goes to the
  target's address, at the port named in the Sockaddr Info O->T item;
  another address in that item is ignored.
- **logix**: `Client.ListTags` stops with `ErrProtocol` after 65536 partial
  replies or 16 MiB of reply data, like a fragmented read;
  `Client.Template` stops after 65536 Read_Template replies.
- **logix**: `TagServer` compares BOOL array indices as 32-bit values, so
  indices of 0x80000000 and above are answered with "access beyond end" on
  32-bit platforms too.
- **logix**: `TagServer` answers Read-Modify-Write on an array member of no
  elements with "access beyond end" instead of reading beyond the tag, and
  a Template Get_Attribute_List whose reply exceeds the reply size with
  0x11.
- **logix**: `TagServer.AddTag` and `AddStructTag` compute tag sizes without
  integer overflow and refuse tags above 16 MiB on every platform.
- **logix**: template decoding refuses structure members above 2 GiB;
  template definitions are parsed without splitting the data after the
  member names.
- **eds**: keywords that name the same number (`Param1` and `Param01`, or a
  repeated `Param1`) give one parameter, enum, assembly or connection: the
  first. `GenerateGo` output no longer grows with such copies, and
  `Validate` reports them as errors.
- **eds**: `Validate` looks up entries through a per-section index, so its
  run time is linear in the number of assemblies, connections and
  references.

### Tests

- New regression tests in server (TLS handshake failures, reply budgets,
  Forward_Close during a multicast Forward_Open, opening while closing,
  delayed discovery at Close), implicit (`Endpoint.Close` of producers),
  scanner (reply intervals, Sockaddr O->T address), logix (tag list and
  template reply limits, BOOL array indices, tag sizes) and eds (numbered
  entries, many assemblies).

### Documentation

- SECURITY.md, docs/LIMITATIONS.md and docs/IMPLICIT.md describe the new
  bounds and the scanner's handling of actual packet intervals;
  ARCHITECTURE.md gives the Multiple Service Packet limit as 1000 embedded
  services, as the code has it.

---

## v0.6.0

**Date:** 2026-11-08
**Previous release:** v0.5.2

## Summary

go-ethernetip is now tested against recorded traffic of real Rockwell
devices: a 1756-L63/A ControlLogix (firmware 15.4) behind its EtherNet/IP
module with RSLinx, RSLogix 5000 and FactoryTalk; a 1756-ENBT/A (4.3); a
Micro850 2080-LC50-48QBB (12.11); a MicroLogix 1400; and unidentified
targets — 20 committed captures, about 200,000 EtherNet/IP messages
([testdata/captures](testdata/captures/README.md)). Every message decodes
and encodes back byte for byte; the client and the Logix client run
against the recorded replies with the recorded originators' requests; the
server and the Logix emulation answer every recorded request they support
as the devices did. The recordings showed three differences, fixed here.
This is evidence from real devices recorded by others, not a conformance
claim.

## Changes

### Fixes

- **logix**: `Client.Template` asks Read Template for attribute 4 × 4 − 20
  octets, as RSLogix 5000 asks the 1756-L63 for its COUNTER (30 words, 100
  octets) and TIMER (24 words, 76 octets) templates, which the controller
  answers in full. It asked for × 4 − 23: against that controller the last
  3 octets of the definition, the end of the last member's name, were not
  read ("U" for "UN", "D" for "DN"). Servers that hold less (the emulation)
  answer the rest, as before.
- **logix**: the emulation stores a written BOOL as 0 or 1: a Write Tag of
  0xFF reads back as 1, as on the recorded Micro850 (16 write-then-read
  sequences); it read back 0xFF.
- **server**: the SendRRData reply carries the request's timeout, as the
  recorded ControlLogix module (32 s, 0 s) and the four Logix-like targets
  (20 s) answer; it was 0. (The Micro850 and the MicroLogix answer a
  constant, 5 and 1024; originators ignore the field.)

### Tests

- `internal/capture`: a pcap/pcapng reader with TCP reassembly
  (retransmissions, gaps, mid-stream starts, segments whose first copy was
  not captured), encapsulation framing, UDP 44818 and 2222, request/reply
  pairing by context and sequence count; its counts equal Wireshark 4.6's.
- `testdata/captures`: 20 captures committed byte-identical under the
  names `<client-or-peer>_<device>_<operation>` (original names, URLs,
  revisions and stated terms in `manifest.json`), with evidence classes A
  to D, `coverage.json` (what each exchange verifies) and `SHA256SUMS`.
- `encap`, `cip`, `implicit`: every recorded message decodes and encodes
  back (the MicroLogix originator's non-zero reserved Forward_Open octets
  are encoded as zeros); truncations and malformed variants are refused.
  `client`: replay against the 1756-L63 (session, ListServices,
  ListInterfaces, routed Identity, Class 3 with RSLinx's parameters), the
  1756-ENBT/A's ListIdentity, a Class 1 Forward_Open with Sockaddr Info,
  and a Class 3 connection to the Micro850. `logix`: the 1756-L63's
  templates; `WriteBit` byte for byte as the recorded HMI; the Micro850's
  Read Tag and Write Tag through the client and the emulation. `server`:
  replay with pinned differences; 300 seeded mutated streams of recorded
  requests.
- Fuzz seeds of recorded messages for 16 fuzz targets.

### Known differences (pinned, not changed)

- The server answers command 0x0001 with "invalid command", the Identity
  attributes 0x65/0x66 with 0x14, and lists its own classes and two more
  attributes for the Message Router's Get_Attributes_All; it does not hold
  the Rockwell-private and Micro800 objects or PCCC. Its ListServices
  announces UDP (the Micro850 does not). The emulation's template
  definitions keep the ";n…" suffix that firmware 15.4 omits;
  Get_Attributes_All of a template is not implemented.

### Documentation

- testdata/captures/README.md; TESTING.md, INTEROPERABILITY.md (recorded
  traffic), docs/LIMITATIONS.md, docs/FEATURE-STATUS.md, docs/LOGIX.md,
  THIRD_PARTY_NOTICES.md, README.md, AGENTS.md.

---

## v0.5.2

**Date:** 2026-11-06
**Previous release:** v0.5.1

## Summary

Qualified against thirteen independent implementations: the interop suite
pins otfabric/ethernetip-interop v0.8.1, which adds cB-Sigma's enip v0.2.0.
No library change.

## Changes

- **interop**: the images of ethernetip-interop v0.8.1, pinned by digest.
  cB-Sigma's enip is a generic client and server: its originator against
  go-ethernetip's target, and go-ethernetip's originator against its
  Logix-style target with the `logix` and `logix-structures` fixtures. Its
  scanner sends no Forward_Close, so its Class 1 case is a recorded limit.
- **interop**: a new case, "Logix tag list with templates (0x6C)": against a
  target that serves templates (cB-Sigma's), each structure tag's type is
  named after its template, read with `logix.Client.Template`. The interop
  node's `tag-list` reports types that way: the element type, and a
  structure's template name instead of `struct 0x100`.
- **Docs**: README (thirteen references, cB-Sigma's enip in the comparison),
  INTEROPERABILITY.md (matrix of the run, cB-Sigma's quirks), PROGRESS.md.

---

## v0.5.1

**Date:** 2026-11-06
**Previous release:** v0.5.0

## Summary

The scanner now always names the configuration instance in the Class 1
connection path, as every other originator does. The interop suite can also
run against OT Fabric's own image.

## Changes

- **scanner**: the Forward_Open (and Forward_Close) path is
  `20 04 24 <ConfigInstance> 2C <O->T> 2C <T->O>`, also with
  `ConfigInstance` 0. Before, 0 left the instance segment out. EEIP.NET,
  eeip.py, python-ethernetip and cB-Sigma's enip send it, instance 0 included,
  and cB-Sigma's adapter refuses the path without it (0x01 / 0x0315). Checked
  on the wire with ConfigInstance 0: cB-Sigma's enip, gologix and
  go-ethernetip's server open the connection. OpENer refuses configuration 0
  in both forms (0x012F; its exclusive owner needs 151), so nothing changes
  there. The server already accepted both forms. No API change.
- **interop**: the opt-in `otfabric` adapter (`ethernetip-interop-otfabric`,
  this library behind the harness contract), selected with
  `ETHERNETIP_INTEROP_ADAPTERS`, and the manual **Self-interop** workflow.
  Results against it are not independent evidence.

---

## v0.5.0

**Date:** 2026-11-05
**Previous release:** v0.4.0

## Summary

Three value and EDS fixes found while hardening ethernetipctl: REAL values
out of range, ULINT and LWORD values above the int64 range, and EDS strings
with control characters.

## Changes

- **logix**: `Floats(cip.TypeREAL, x)` fails with `ErrType` for a finite
  value outside the REAL range; it wrote an infinity. Infinities and NaN are
  still accepted; values inside the range are still rounded to the nearest
  REAL. New `Uints(t, vs ...uint64)` builds unsigned values, including ULINT
  and LWORD values above 2^63−1, which `Ints` cannot take.
- **eds**: `Build` refuses a vendor name, description, product name,
  assembly name or connection name with a control character. An EDS string
  has no escape for a newline, so such a name gave a file that does not
  parse.
- **Tests**: `TestTargetTimesOutOriginator` waits for the output to leave
  run instead of checking it once. The connection leaves the registry just
  before it is shut down, so a single check could fail under load.
  `TestScannerManyAdapters` uses a 20 ms RPI (5 ms connections timed out on
  a loaded macOS runner).

---

## v0.4.0

**Date:** 2026-11-04
**Previous release:** v0.3.4

## Summary

Hardening after a full SAST review (gosec and opengrep at low/low, 119
findings to 0, fixed in code) and new hostile-peer, chaos and fuzz tests.
Several values that were silently truncated to 8 or 16 bits are now refused,
and a hostile peer can no longer hang `Server.Close`, exhaust connections or
make a client loop or allocate without bound. Go 1.26 is the minimum.

## Changes

- **Go 1.26** minimum (CI on 1.26 and 1.27); `go fix` applied.
- **cip**: `Path.Class` and `Path.Attribute` return `false` for a logical
  value above 0xFFFF instead of its low 16 bits; `AppendString2` and the
  other Append encoders leave the buffer unchanged on error.
- **encap**: `AppendCPF` leaves the buffer unchanged when an item is longer
  than 65535 octets.
- **server**: a request for a class above 0xFFFF gets 0x05 (path
  destination unknown) or, in a Forward_Open path, 0x01/0x0315, instead of
  reaching the class with the same low 16 bits. `Close` now closes TCP
  connections that never registered a session (it waited for their
  inactivity timeout, forever with `WithInactivityTimeout(0)`). Connections
  without a session are capped at 2 × `WithMaxSessions` + 16. The
  `WithMaxConnections` limit holds under concurrent Forward_Opens.
  `WithMaxConnections` above 65535 is `ErrInvalidOption`. At most 256 delayed
  ListIdentity replies wait at once. A reply too large for its packet is
  answered with 0x11 (reply data too large) instead of no reply. A Class 3
  reply is bounded by the connection's T->O size, sequence count included:
  beyond it the answer is 0x11 (it was sent whatever its size), and a
  Class 3 Forward_Open with an O->T size below 4 or a T->O size below 6
  octets, too small for any message, is refused with 0x01/0x0127 or 0x0128
  and the smallest size accepted. New `WithMaxConnectionsPerOriginator`
  limits the connections (Class 0, 1 and 3) of one originator address,
  refused beyond it with 0x01/0x0113; off by default. Class
  attributes 2 and 3 and the Message Router counts saturate at 0xFFFF. The
  ListIdentity reply delay comes from a sequence seeded from crypto/rand per
  server, with no allocation per reply.
- **client**: `Reset` with a type above 255 and `GetAttributeList` with more
  than 65535 attributes or a negative size are `ErrInvalidOption`; an
  attribute status above 0xFF in a Get_Attribute_List reply is
  `ErrProtocol` (it was cut to a byte, so 0x0100 read as success).
  `Discover` skips a datagram it cannot read instead of failing with
  `ErrConnectionLost`: on Windows a reply larger than 1500 octets
  (WSAEMSGSIZE) or an ICMP port unreachable (WSAECONNRESET) ended the
  collection and lost the devices still to answer.
- **scanner**: an RPI above 0 and below 1 µs is `ErrInvalidOption` (it was
  sent as 0).
- **logix**: a type code above one octet (e.g. 0x01C4) is `ErrProtocol` in
  the client and a type mismatch (0xFF/0x2107) in `TagServer`; it read as
  the type of its low octet. A fragmented read stops at 65536 fragments, at
  count × element size, and on a fragment of another type or handle; a
  write above 16 MiB is `ErrInvalidOption` (the bound of a read); a
  template reply with an unrequested or repeated attribute is
  `ErrProtocol`; `AddTemplate` refuses more than 65535 members;
  `Template.Decode` copies its input once and its fields share it (a hostile
  template allocated 153 MiB). `TagServer` offsets cannot go negative on
  32-bit platforms, and a 32-bit class in a tag-list path no longer matches
  the Symbol class.
- **eds**: [Device] errors name the line; an assembly member above 524280
  bits is refused (new constant `MaxAssemblySize`); `GenerateGo` writes no
  struct for a layout above 65535 octets.
- **Tests**: hostile-originator and hostile-adapter suites
  (`server/hostile_test.go`, `client/hostile_test.go`,
  `logix/hostile_test.go`, `e2e/hostile_test.go`), a truncating chaos proxy,
  boundary tests for every length field, and fuzz targets
  `FuzzServerStream`, `FuzzClientReply` and `FuzzReadReplies`.
- **Interop**: the twelve reference images of ethernetip-interop v0.6.1,
  pinned by digest (upstream pins unchanged); shared CI v3.3.1.
- **Internal tools**: generators read and write through `os.Root` and write
  0600; the interop node rejects out-of-range flags, revisions and members
  instead of truncating them.

---

## v0.3.4

**Date:** 2026-10-31
**Previous release:** v0.3.3

### Changed

- Policy 1.2: build output in `bin/` and `release/`, a per-package coverage floor, and more tests and CI. No change in behaviour.

---

## v0.3.3

**Date:** 2026-10-30
**Previous release:** v0.3.2

## Summary

A request right after a lost session no longer fails with that session's old
error.

## Changes

- **client**: the session is released before requests see its failure. A
  retry could otherwise find the dead session and fail at once with the old
  error, without reconnecting (`WithAutoReconnect`) or reporting
  `ErrNotConnected`, until the reader goroutine had run. The state handler now
  reports the disconnection before pending requests fail, from whichever
  goroutine ended the session.

---

## v0.3.2

**Date:** 2026-10-27
**Previous release:** v0.3.1

## Summary

Interop qualified against otfabric/ethernetip-interop v0.5.0, whose OpENer
image follows OpENer's master (2.3-591, `0e1ab7e`; the new upstream commits
only change OpENer's own CI). No change to the library's code.

## Changes

- **Interop**: the twelve reference images of ethernetip-interop v0.5.0,
  pinned by digest; the matrix is unchanged.
- **README**: the OpENer version compared.

---

## v0.3.1

**Date:** 2026-10-26
**Previous release:** v0.3.0

## Summary

Interop with a twelfth independent stack, loki-os's go-ethernet-ip
(otfabric/ethernetip-interop v0.4.0, pinned by digest): 184 cases pass,
0 fail, 146 N/A. No change to the library's code.

## Changes

- **Interop**: go-ethernet-ip (loki-os) by its declared capabilities: 11
  cases pass; Logix Write Tag N/A (it writes a tag only whole).
- **README**: one comparison table of go-ethernetip and all twelve
  reference stacks.
- **Tests**: `TestChaosExplicit` polls for recovery with a deadline; the
  scanner tests' shared configuration has a 64-RPI timeout (flaky on loaded
  macOS Intel runners before).

---

## v0.3.0

**Date:** 2026-10-26
**Previous release:** v0.2.1

## Summary

Seven more independent stacks in the interop suite: libplctag, gologix,
pylogix, etherip, eip-rs, node-ethernet-ip and EEIP.NET
(otfabric/ethernetip-interop v0.3.0), in both directions where they have
the role, with a capability-driven suite that runs every case a stack
declares. The new peers found three defects in the server and the Logix
emulation, fixed here.

## Changes

### Fixes

- **logix**: Template attribute 4 is sized so that reading the definition
  takes attribute 4 × 4 − 23 octets, as Rockwell's *Logix 5000 Controllers
  Data Access* (1756-PM020) specifies; it was − 21, and pylogix,
  node-ethernet-ip and libplctag read 2 octets short (the last member name
  truncated). The client reads − 23 octets too. A Read Template starting at
  or past the end is refused (pylogix looped forever on an empty success).
- **server, logix**: a request on a Class 3 connection carries the
  connection's reply budget (`server.Request.MaxReply`: its T->O size less
  the sequence count and the reply header); Logix tag replies keep within it
  with a partial transfer. Before, a 300-DINT read on a 504-octet connection
  answered 1228 octets, which libplctag could not take.
- **server**: a Multiple Service Packet may carry up to 1000 services (was
  200, refused with 0x02); node-ethernet-ip sends about 220 Read Tag
  requests in one Large_Forward_Open packet.

### Tests

- Interop: libplctag, gologix, pylogix, etherip, eip-rs, node-ethernet-ip
  and EEIP.NET against the library's target (adapter, logix and
  logix-structures fixtures), and the library's originator against
  libplctag's ab_server and gologix. Cases run by the stacks' declared
  capabilities; documented limits of a stack are recorded N/A with the
  reason. The matrix covers eleven references.
- README: the comparison covers the seven new stacks.

---

## v0.2.1

**Date:** 2026-10-26
**Previous release:** v0.2.0

## Summary

A fix of the adapter server: ListIdentity over UDP could be off at random.

## Changes

### Fixes

- **server**: `Listen` binds the UDP socket of the explicit port (ListIdentity
  over UDP) before the I/O endpoint. An I/O endpoint on an ephemeral port
  (`WithIOAddress("host:0")`) could take the explicit port's number
  (Windows hands out the same numbers for TCP and UDP); the UDP socket then
  failed to bind and the server answered ListIdentity over TCP only, with
  only a warning in the log, so discovery found nothing. When the I/O
  address is unusable, `Listen` now also releases the UDP socket.

### Tests

- `TestListenUDPBeforeIO`: explicit and I/O address on the same port; the
  explicit UDP socket keeps it, `Listen` reports the I/O endpoint, and both
  ports are released.
- The chaos monkey's invariants: a write whose reply was lost may be
  applied after later writes (its request can arrive late from a dying
  connection); such values, and the bits of unconfirmed bit writes, stay
  possible. The monkey had flagged a correct late arrival as an error.
- The scanner's API test allows a longer stall on loaded runners and
  reports the connection state when the input does not arrive.

---

## v0.2.0

**Date:** 2026-10-26
**Previous release:** v0.1.0

## Summary

More interoperability: listen-only connections, configuration data, Logix
bit writes, structures and STRING verified against the references
(otfabric/ethernetip-interop v0.2.0: 63 cases pass, 0 fail, 13 N/A, up
from 49), and the defects those cases found fixed. A feature comparison
with the four reference stacks, a chaos monkey, more end-to-end tests.

## Changes

### Fixes

- **implicit**: several multicast connections of one endpoint can consume
  one production (an owner and its listen-only connections); before, the
  second Open failed with "connection ID in use".
- **implicit**: an endpoint bound to one address sends multicast from, and
  joins groups on, that address's interface instead of the default
  route's; a group is left on the interface it was joined on (on Linux,
  leaving one joined on a given interface failed silently, and joining it
  again failed with "address already in use").
- **logix**: template definitions give a BOOL member the plain BOOL type
  (0x00C1), its bit in the info word, as Logix does; pycomm3 read the old
  encoding as a template ID and could not open the controller.
- **logix**: the emulation addresses BOOL arrays by DWORD (`Bits[1]` is
  bits 32 to 63) and lists them as DWORD arrays, as Logix does and pycomm3
  and libplctag expect. **Behaviour change**: an index into a BOOL array
  of the emulation used to count bits.
- **logix**: a Write Tag to a BOOL member ignores trailing octets, as for
  the other types (pycomm3 repeats the request).
- **client**: with `WithTLS` and no `ServerName`, the certificate is
  verified against the host dialed, as `tls.Dial` does; before, the
  handshake failed unless `ServerName` or `InsecureSkipVerify` was set.

### Additions

- `implicit.WithMulticastInterface`, `scanner.WithMulticastInterface`.
- `ethernetip.ConnectionInfo.Group`: the T->O multicast address.

### Tests and docs

- Interop: configuration data (scanner to OpENer, EIPScanner to the
  server), listen-only next to a multicast owner (OpENer), refusals for
  configuration size and listen-only without owner, pycomm3 bit writes,
  BOOL array writes, structure reads and writes, STRING, Write Tag
  Fragmented, and the tag list with structures.
- End to end: listen-only, Class 0, TLS (explicit, Class 3, untrusted
  certificate), discovery, three adapters on one scanner endpoint; a
  seeded chaos monkey mixing explicit, Class 3, Logix and Class 1
  operations and client churn through a faulty proxy.
- README: a feature comparison with OpENer, EIPScanner, pycomm3 and cpppo.

---

## v0.1.0

**Date:** 2026-10-26
**Previous release:** none

## Summary

The first release: a pure Go EtherNet/IP and CIP implementation with an
explicit messaging client, an I/O scanner, an adapter server, the Rockwell
Logix tag services with an emulation, and Electronic Data Sheet tooling,
tested against OpENer, EIPScanner, pycomm3 and cpppo
(otfabric/ethernetip-interop v0.1.0).

## Changes

### Protocol

- **Encapsulation**: all session and list commands over TCP, ListIdentity,
  ListServices and ListInterfaces over UDP, SendRRData and SendUnitData,
  the common packet format with every item in use, status codes, size
  limits, inactivity timeout; EtherNet/IP over TLS.
- **CIP**: data types, EPATH in padded and packed form, requests and
  responses, Multiple Service Packet, Unconnected_Send routing,
  Forward_Open, Large_Forward_Open, Forward_Close; a generated catalog of
  classes, services, general and Connection Manager statuses, data types,
  device types and vendors with their public sources.
- **Client**: unconnected and routed explicit messaging, Class 3
  connections, typed attribute helpers, discovery, auto-reconnect, metrics.
- **Scanner**: Class 0/1 connections, point-to-point and multicast,
  exclusive owner, input only, listen only, run/idle, initial output and
  idle start, reconnect.
- **Server**: Identity, Message Router, Assembly, Connection Manager, Port,
  TCP/IP Interface and Ethernet Link objects; user objects; Class 0/1/3
  target connections with ownership rules, shared multicast production,
  change-of-state production; limits.
- **logix**: tag reads and writes with fragmentation, bit writes, tag lists,
  templates, UDT decoding; `TagServer` emulation.
- **eds**: parser, validation, formatter, builder, Go code generator.

### Tests

- Unit, end-to-end, chaos (TCP and UDP faults, forged datagrams), stress,
  leak checks, fuzz targets for every decoder, benchmarks; combined
  coverage above 90%.
- Interop against otfabric/ethernetip-interop v0.1.0: OpENer, EIPScanner,
  pycomm3, cpppo.

---
