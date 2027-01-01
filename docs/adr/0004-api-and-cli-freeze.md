# ADR 0004: What changes before the API and the command line are frozen

- **Status:** Accepted on 2027-01-01, with the amendments of the maintainer's
  review: they are in points 3 and 9 of the library and in points 1, 2 and 7 of
  the command line. The freeze itself (v1.0.0) is a separate decision.
- **Date:** 2027-01-01
- **Deciders:** the maintainer
- **Supersedes:** nothing.

## Context

Milestone 5 of the [roadmap](../ROADMAP.md) left nine points of the library and
six of `ethernetipctl` to decide before their contracts are frozen. Each is a
break now, or becomes one afterwards. The maintainer gave a direction for the
nine on 2027-01-01, and for 64-bit integers in JSON. This record turns the
directions into signatures, and has a seventh question of the command line
that came up since.

"Frozen" means v1.0.0 and the compatibility rules of the organisation: after
it, an incompatible change needs a new major version.

## The library

| | Decision | For a caller |
|---|---|---|
| 1. Output on connection loss | No change | Nothing |
| 2. `implicit.EndpointOption` | Options that can fail; one constructor for a socket | Break, small |
| 3. `Close` | `Close() error` and `Shutdown(ctx) error` everywhere | Break, mechanical |
| 4. Metrics interfaces | No change; a rule for additions | Nothing |
| 5. Mutable defaults | Functions | Break: add `()` |
| 6. `logix.Client.Template` | A deep copy | None in the types |
| 7. Outcomes and access | Stay separate | Nothing |
| 8. `client.Conn` | `Done` and `Err` | Addition |
| 9. `eds.Connection.Class` | `Classes() []uint8` instead | Break, small |

1. **Output on connection loss.** `Assembly.OnWrite` keeps to data that an
   originator sent. The end of a connection is no data, and no call with
   invented data reports it: `Assembly.Run` is false then, and
   `ServerMetrics.OnConnectionClosed` tells of it. A callback of its own can be
   added after the freeze, so it waits for somebody who needs it.

2. **Options of an endpoint.** `type EndpointOption func(*endpointOptions) error`,
   as `client`, `server` and `scanner` have it. `WithCloseTimeout` refuses a
   duration that is not positive with `ErrInvalidOption`; today the endpoint
   ignores it and the three others refuse it. `NewEndpoint` has no error to
   return and goes; `ListenConn` does the same with the check.
   `logix.ClientOption` gets the same form, since its limits too are ignored
   when they are out of range; `NewClient`, which cannot fail, goes in favour of
   `logix.New`. `TagServerOption`, `BindOption` and `l5x.Option` stay:
   the first configures a simulation, the second has no values, and the third
   documents that a limit that is not positive keeps its default.

3. **Ending something.** One rule for `Client`, `Conn`, `Server`, `Scanner`,
   `IO`, `Endpoint` and `implicit.Connection`:

   - `Close() error` ends it within the close timeout of its owner, without a
     context, so that all of them are an `io.Closer`;
   - `Shutdown(ctx) error` is the same within `ctx` as well, and reports what it
     had to abandon.

   To change: `Scanner.Close`, `IO.Close` and `Conn.Close` lose their context;
   `IO` and `Conn` get a `Shutdown`; `implicit.Connection.Close` returns an
   error. A caller of `Close(ctx)` writes `Shutdown(ctx)`; the compiler finds each
   one. The semantics are the same for all seven, and a test of each type has
   every line of this table:

   | | |
   |---|---|
   | What ends | New use fails with `ErrClosed`, and so does what is in progress. Nothing is delivered to the application once the call returned |
   | The target | `Conn`, `IO` and `Scanner` send a Forward_Close for what is open, within the bound; `Client` sends UnRegisterSession. The object is closed whatever the target answers |
   | Bound | `Close`: the close timeout of the owner (`WithCloseTimeout`, 5 s by default). `Shutdown`: that or the end of `ctx`, whichever is first. Past it the library still waits for its own work, and no longer for code of the application |
   | Repeated | The first call does the work. A later `Close` or `Shutdown`, in any mixture, waits for the first within its own bound and returns nil |
   | At the same time | As repeated. One that reaches its bound first returns an error that matches `ErrClosed` and the error of the bound |
   | From a callback | The first call does not wait for the one goroutine that may be its caller, and counts it as abandoned. A later call returns nil at once |
   | Errors of `Close` | What could not be done: a Forward_Close without success, a socket that did not close. Code of the application that was left running is not an error of `Close`; `Abandoned` counts it |
   | Errors of `Shutdown` | Those of `Close`, and with goroutines abandoned an error that matches `ErrClosed` and the error of the bound, with their number |
   | After the peer ended it | nil, and nothing is sent |

4. **Metrics.** The interfaces stay as they are and never get another method.
   What is new comes as an optional interface that the library looks for, as
   `IODropConnMetrics` does. The rule goes into API.md.

5. **Defaults.** `logix.StringTemplate()` and `server.DefaultIdentity()` return a
   new value at each call. Today a program, or a package it imports, can change
   them for everybody, in a race with the reads of the library.

6. **Templates.** `Client.Template` returns a deep copy, members included. What
   the client keeps is then out of reach; the library itself goes on with what
   it keeps, so browsing costs nothing more.

7. **Outcomes and access.** The three outcome types answer three questions:
   what became of a write (`logix`), whether a controller fits a project
   (`logixproject`), and how two values compare (`logixsnapshot`). They share
   the word and no value. The two access types have the same four values but not
   the same evidence: `l5x.Access` is what a file declares and
   `logix.ExternalAccess` what a controller tells. Comparing them is a step that
   can fail, and one type would let a declared access pass for a verified one.
   Sharing would also make `logix` import the project reader.

8. **`client.Conn`.** `Done() <-chan struct{}` is closed when the connection has
   ended, by `Close` or with its session. (A target that drops only this
   connection tells nobody; the next request fails.) `Err() error` is nil
   until then, and afterwards `ErrClosed` or what ended it, as the next request
   would report it. This differs from `Client` in one point, which the document
   of both will say: a client outlives its sessions, a `Conn` does not.

9. **Transport classes of an EDS connection.** `Classes() []uint8` lists the
   flagged ones in order; none is an empty list. Today `Class` returns the
   lowest flagged class without a sign that there are others, and -1 when there
   is none. (The roadmap said that -1 meant several; it was wrong.)

   **Generated code never chooses a class in silence.** The scanner has the
   classes 0 and 1. For a connection that flags one of them, `GenerateGo` writes
   the one function, as today, and its comment names the other classes of the
   file. For a connection that flags both, it writes two functions, with the
   suffixes `Class0` and `Class1`, and none without: the program names the class
   that it uses, and code generated before does not compile on with another
   meaning. The two differ in more than a number (class 1 has a sequence count
   and tells new data from repeated data), and the file gives no preference.

## The command line

| | Decision | For a script |
|---|---|---|
| 1. Route of `forward-close` | From `--route`, refused without a choice. In v0.18.0 | Break, loud |
| 2. 64-bit integers in JSON | Decimal strings, always | Break |
| 3. Field names | One name for one thing | Break |
| 4. Exit 0 when an optional part is refused | Stays | Nothing |
| 5. `ETHERNETIPCTL_PORT` on commands that write | Stays | Nothing |
| 6. Codes of a failed output | One | Break, small |
| 7. Every command that changes a device | As 1. In v0.18.0 | Break, loud |

1. **`forward-close`** ends a connection that somebody uses. The route comes from
   `--route` only; with `ETHERNETIPCTL_ROUTE` set and no `--route` it is refused
   (exit 3). Otherwise a connection opened with `--route=` is looked for behind
   the route of the variable. Brought forward to v0.18.0 by the maintainer.

2. **64-bit integers.** The values of LINT, ULINT and LWORD are decimal strings
   in every result and in the lines of `tag watch`, also when they are small: the
   type decides, never the value. So it is in a snapshot already, and the
   snapshot format, version 1, does not change. Types of up to 32 bits stay
   numbers, and so do the command's own counters (`seq`, `round`, `size`).

3. **Names.** `device_type_name` in `eds inspect` too, where it is `type_name`.
   `dims`, an array, for a member of a project, where it is the number
   `dimension`. `enum_count` and `member_count` for the two counts of `eds inspect`
   that are called `enum_values` and `members`, a name that is a list elsewhere.
   `type_name` in `interfaces` stays: it is the type of a CPF item. With point 9 of
   the library, `eds inspect` gets `classes` in place of `class`.

4. **Exit 0** with a refused optional part stays. The result has what was asked
   for, and says what was refused; a script that needs the part looks for the
   `error` beside it.

5. **The port** stays. It completes the host that the command line names, every
   result shows the whole `target`, and no earlier version treated it otherwise.
   The route is different: it replaces the device that answers.

6. **Output.** `output_write_failed` for everything that could not be written, a
   table included (`table_render_failed` until now). `json_encode_failed` is left
   for a value that has no JSON, which would be a defect of the command. The exit
   code stays 10.

7. **`write`, `reset`, `assembly write`, `tag write`, `tag write-many`,
   `forward-open` and `io`** are refused in the same way. Until v0.17.0 most of
   them went to the host itself when the variable was set, with a line on stderr,
   while the reading commands followed it. Brought forward to v0.18.0 by the
   maintainer.

## Consequences

- One release of the library (v0.27.0) with the breaks of points 2, 3, 5 and 9,
  each under "Breaking" with the line to write instead; then one of the command
  (v0.19.0) with its points 2, 3 and 6. No deprecated forms are kept: they would
  be frozen with the rest.
- The golden files of the command change in points 2 and 3, and only there.
- The format of snapshots and its fixtures do not change.
- The freeze itself is another decision, after these releases were used. No
  physical controller has been used so far. The maintainer prefers that one is
  before v1.0.0; the releases before it do not wait.

## Alternatives

- **Freeze as it is.** Possible: every point has a way around it. The mutable
  defaults and the kept template would then stay a way to change the library
  from outside, and the differing forms of `Close` a thing to look up.
- **`OnWrite` with run false on connection loss.** It would report data that
  nobody sent.
- **One access type in `cip`.** It would avoid the import, and not the mixing of
  declared and verified access.
- **64-bit integers as numbers, or as strings above 2^53 only.** The first is
  rounded by JavaScript and older `jq` without a sign; the second gives a field
  two types.
