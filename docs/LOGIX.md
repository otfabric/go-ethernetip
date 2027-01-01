# Rockwell Logix tag services

These services are **vendor-specific extensions** of CIP implemented by
Rockwell Automation Logix controllers (ControlLogix, CompactLogix,
GuardLogix) and compatible devices. Generic EtherNet/IP devices do not have
them. They live in package `logix`, apart from the CIP packages.

## Client

`logix.NewClient(doer)` works over a `*client.Client` (unconnected; usually
`WithRoute` and the route `cip.ParseRoute("1/0")` to reach slot 0) or a `*client.Conn`
(Class 3, `ConnectionOptions{Large: true}` with `WithMaxData(3900)`, as
Logix programming tools do).

| Method | Service |
|---|---|
| `Read(ctx, tag, count)` | Read Tag 0x4C, then Read Tag Fragmented 0x52 while the controller answers partial transfer |
| `Write(ctx, tag, value)` | Write Tag 0x4D, or Write Tag Fragmented 0x53 above the maximum data |
| `WriteBit(ctx, "Flags.3", size, set)` | Read-Modify-Write 0x4E |
| `ReadMany(ctx, tags)` | Read Tag in Multiple Service Packets |
| `ListTags(ctx, program)` | Get Instance Attribute List 0x55 on the Symbol object, with continuation |
| `Template(ctx, id)`, `DecodeStruct(ctx, id, value)` | Template object attributes and Read Template (attribute 4 × 4 − 20 octets, as RSLogix 5000 reads a 1756-L63's templates); UDT decoding |
| `ProgramName(ctx)` | Program Name object 0x64 |
| `ReadTags(ctx, tags)`, `WriteTags(ctx, tags)` | Read Tag and Write Tag of several tags in Multiple Service Packets, one outcome each |
| `Poll(ctx, interval, tags, f)` | `ReadTags` at an interval |
| `ReadChangeMark(ctx)`, `CheckChanges(ctx)` | Get Attribute List on class 0xAC |
| `Browse(ctx)` | `ListTags` of the controller and of every program, each tag with its kind |
| `Kind(ctx, tag)` | the kind of one tag of `ListTags`: what 1756-PM020H allows for it |
| `Bind[T](ctx, c, tag)` | none of its own: the tag list, the templates and class 0xAC |
| `BindReadOnly[T](ctx, c, tag)` | the same; the binding has no method to write |

Tag names: `Tag`, `Program:Main.Tag`, `Tag[3]`, `Tag[1,2]`,
`Tag.Member[2].Sub`, `Tag.5` for bit 5 (`WriteBit`), and the tags of I/O
modules, `Local:1:I.Data[0]` (one symbol with colons). Values:
`logix.Ints(cip.TypeDINT, 1, 2)`, `logix.Uints(cip.TypeULINT, 1<<63)` (for
ULINT and LWORD values above the int64 range), `logix.Floats(cip.TypeREAL,
1.5)` (a finite value outside the REAL range fails rather than becoming an
infinity), `logix.Strings("text")` (the predefined STRING structure); read back with
`Int`, `Uint`, `Float`, `Bool`, `Text`. BOOL arrays are DWORDs, as in
Logix: `Bits[1]` is the DWORD of bits 32 to 63 (the index counts DWORDs),
and the tag list reports a BOOL array as a DWORD array whose dimension is
the number of bits. `Bool(i)` of a DWORD value is bit i.

`ListTags` stops with `ErrProtocol` beyond 65536 replies or 16 MiB of
them, and `Template` beyond 65536 Read Template replies for one
definition, as a fragmented read does: `WithMaxTagListReplies`,
`WithMaxTagListData` and `WithMaxTemplateReplies` raise or lower these
bounds (a value below 1 keeps the default).

### Go types for tags

`Bind` compares a Go type with the type the controller gives a tag, before
the first value is read, and returns a `Binding` that reads and writes it:

```go
type Motor struct {
	Enabled bool
	Speed   int32
	Current float32 `logix:"MotorCurrent"`
}

b, err := logix.Bind[Motor](ctx, c, "Program:Main.Pump")
if err != nil {
	return err // every member that differs, by name
}
m, err := b.Read(ctx)
```

- The offsets come from the controller's template, never from the order of
  the Go fields. A template whose octets are not one member each (members
  that overlap, a BOOL without a hidden host, an unknown hidden member) is
  refused, not guessed.
- Each type has one Go type: a DINT is an `int32` and not an `int`, a UDINT
  not a DINT, a STRING a `string`. A structure needs a field for every
  member. Arrays of more than one dimension are refused.
- 1756-PM020H (pages 33 and 37) does not allow a predefined,
  Add-On-Defined or module structure to be accessed as a whole, nor a
  user-defined one that contains such a type; a STRING member counts.
  `Bind` refuses them with `ErrAccess`. **`ByMember()`** binds them all
  the same: each atomic member is read by its name, the type may leave
  members out, and `WriteMembers` writes the members named and no others.
  `logix.Timer`, `logix.Counter` and `logix.Control` are the types for the
  three common ones. The values read by member are not of one moment.
- `Write` reads a structure first, so that unused bits and padding go back
  as they were, and writes it once. It is no transaction: what the program
  changes between the two is overwritten in those bits.
- `Bind` always asks for the external access of the tag, and `Write` and
  `WriteMembers` go out only when the controller answered **Read/Write**. A
  tag that is read-only, whose access has a value of unknown meaning, or
  whose access the controller does not tell can be read; its writes fail
  with `ErrAccess` before anything is sent. `WithoutAccessCheck()` leaves the
  last two to the controller, for a target without the attribute (firmware
  before revision 18, simulators); it does not open a tag known to be
  read-only. The external access of a member is not in the tag list or the
  template: nothing can check it before the controller does.

The methods of the client (`Write`, `WriteBit`, `WriteTags`) are the protocol
and ask nothing first: the controller alone enforces the access.

### Changes of the controller

A Logix controller tells through class 0xAC, instance 1, whether its tags
and structures changed (1756-PM020H, pages 51 to 53): five attributes that
a download or an online edit changes. `CheckChanges` compares them with the
last ones and drops the held templates and tag lists when they differ; the
end of the session drops them as well. A `Binding` reads them before and
after a write and after a read, and answers `ErrChanged` rather than use
what it knew. These are requests of their own, not one step with the write: a
change between them can leave the value in the tag there is then, and the
error matches `ErrOutcomeUnknown` too. The attributes have no names and no meaning beyond "not the
same as before": equal marks do not identify a project or a version.

A device without the object, and a controller during a download, answer
`ErrNoChangeMark`. `WithoutChangeCheck()` binds without the check, for a
device that never has it.

What this rests on:

| Evidence | |
|---|---|
| Specification | 1756-PM020H, pages 51 to 53: the request, the reply with its number of attributes, status 0x05 and 0x10, when to refresh |
| Recorded controller | A 1756-L63 (firmware 15.4) answering class 0xAC. No recording has the manual's five attributes in one reply, or a change between two reads |
| Simulated | The emulation and unit tests: changes, a download, a locked controller, malformed replies |
| Live, independent implementation | **Not verified.** cpppo 6.1.0 has the object with the manual's example values, and leaves the number of attributes out of its reply, which is refused; the other servers of the interop suite do not have it |

### Several tags, and writes without an answer

`ReadTags` and `WriteTags` pack as many tags in a message as fit and give
one result for each: an unknown tag does not hold back the others. The
message is **not atomic**: the controller may run its program between two
of the tags.

Each write ends as one of four outcomes:

| `Outcome` | |
|---|---|
| `OutcomeWritten` | the controller confirmed it |
| `OutcomeRefused` | the controller answered with a status that refuses it |
| `OutcomeNotSent` | nothing left the client |
| `OutcomeUnknown` | it was sent, and nothing says what became of it (`ErrOutcomeUnknown`) |

The library never repeats a write whose outcome is unknown, and `WriteTags`
sends nothing after one: read the tags and decide. `OutcomeOf(err)`
classifies the error of `Write` in the same way.

`Poll` reads the tags at an interval and calls a function for each round;
when a round takes longer than the interval, the next ones are skipped and
counted in `Round.Missed`, not made up for. It is polling with explicit
messages, not cyclic I/O: a value that comes and goes between two rounds is
not seen, and no data is exchanged with a guaranteed interval.

### What a binding guarantees

Code that is generated from a project builds on these; a change to one of
them is a breaking change.

| | Guaranteed | Not claimed |
|---|---|---|
| **Schema** | The Go type agrees with the type the controller described when the tag was bound; every difference is in the `MismatchError` | That it is the project the type was written for: another project can have the same tags and types |
| **Metadata held** | Templates, tag lists and bindings end together: with a change of class 0xAC that `CheckChanges` or a binding sees, with `Refresh`, and with the session. A binding does not come back; the tag is bound again | That a held description is current between two checks, or at all with `WithoutChangeCheck` for as long as the session lasts |
| **Change detection** | Three things are told apart: other values of class 0xAC (`ErrChanged`), a session that ended (`ErrChanged` for a binding of the old one), and no object to ask (`ErrNoChangeMark`) | What changed, that a download or an online edit was the cause, or that equal values are the same project |
| **Uncertain metadata** | A layout that is ambiguous, a type that is not known and a form that is not supported are errors (`ErrMismatch`, `ErrAccess`). Nothing falls back to an address, to raw octets or, unless `ByMember` asks for it, to access by member | That the controller would refuse it too |
| **Access** | A binding writes only a tag that the controller listed as Read/Write, unless `WithoutAccessCheck` is given | The access of a member of the tag: the controller tells it nowhere and refuses the write itself. A change of the access after `Bind` that class 0xAC does not show. `Write` and `WriteTags` of the client ask nothing |
| **Several tags** | One outcome for each tag | That they are read or written at one moment, or all or none |
| **Unknown outcome** | `ErrOutcomeUnknown`; the library does not send the write again | What the tag holds: read it |

Not there yet, and reported as errors or absent rather than approximated:
aliases (an alias is a tag of its own in the tag list; which tag it stands for
is only in the project), arrays of more than one dimension in a Go type, and
the constant attribute of a tag. See [LIMITATIONS.md](LIMITATIONS.md) and
[ROADMAP.md](ROADMAP.md).

## Emulation

`logix.NewTagServer()` holds tags (`AddTag`, `AddStructTag`,
`AddTemplate`, `Set`, `Get`, `OnWrite`) and `Attach(srv)` serves them:
symbolic and instance addressing, fragmentation on element boundaries,
Read-Modify-Write, the tag list with continuation, templates, the program
name. pycomm3's `LogixDriver` and cpppo's client work against it (see the
interop matrix). Write Tag ignores octets after the data, as controllers
do: pycomm3 1.2.16 sends its write requests twice in one message.
`OnWrite` runs as a handler of the request: when it does not return
normally, the server logs it and answers 0x10; the tag stays written.

`CheckRead` and `CheckWrite` let the application refuse a tag's reads and
writes, by name and by instance alike, with a general status of its
choice. `CheckRead` is asked without the lock: it may take time and may
call the `TagServer`'s methods; it holds only the session of the request
it is asked for, and an allowed read is served with the tag's data as it is
after the check. `CheckWrite` is
asked with the whole value the write would leave, without the lock: it may
take time (forward the value to a device, say), and the tag reads its old
value meanwhile. Only when it answers success is the write applied, to the
tag as it is then: the elements it addresses are stored whole, and a
Read-Modify-Write modifies the current value, so concurrent writes are not
lost. A refused write leaves the tag as it was and calls no `OnWrite`. Each
fragment of a fragmented write is asked about on its own.

`SetAccess` gives a tag an external access: a read-only tag refuses writes
with 0x0F, and a tag with `AccessNone` is not in the tag list and answers
0x05. The tag list has it as attribute 10 of the Symbol object, and the
octets of an element as attribute 7, as recorded controllers do.
`SetMemberAccess` does the same for a member of a template, in every tag of
that type. A structure with a member that is not read/write, at any depth,
cannot be written as a whole, and one with a member of `AccessNone` cannot
be read as a whole (1756-PM020H, page 33); its other members can.
`SetAllMemberAccess` sets several members of a template in one step.
`SetConstant` makes a tag one that no client writes.

What a controller answers for a refused access is not in 1756-PM020H: 0x0F
is what cB-Sigma's enip answers for a tag, and this emulation answers it
for a member and a constant too. A client is told neither the access of a
member nor which tags are constants.

`AddAlias("PumpSpeed", "Pump.Speed")` adds another name for a tag, an
element, a member or a bit, which must exist. It has no value of its own.
The access through it is the least of its own and of everything on the way
to the storage, so an alias never opens what its target closes, and an
alias of a constant is a constant. `CheckRead`, `CheckWrite` and `OnWrite`
hear the name of the tag that has the storage. The manual has aliases in
the tag list (page 41) and does not say how they look there: the emulation
lists one as a tag with the type of its target and the access that is left.

`SetAll` sets several values in one step: a request sees all or none of
them. A client that reads them with several requests, or several in one
packet, can still see values from before and after. `CheckAll` says whether
logic could set them, constants included, and gives the change mark it holds
for; `SetAllAt` sets them only while the tags have that mark.

`Replace` gives the emulation the tags, templates and program name of
another `TagServer` in one step, as a download would. A request that waits
for `CheckRead` or `CheckWrite` meanwhile answers 0x10 and touches neither
database. The database is moved, not copied: the other `TagServer` is empty
afterwards, keeps its program name, checks and limits, and may be filled
again; its checks and `OnWrite` do not come along. The connections stay, and a client that kept instance numbers may
reach another tag with them: what a controller does with either is not
documented.

`Intercept` is given each read and write of a tag, with the name in the
request and that of the tag behind an alias. It can delay the request, answer
in its place, or do something after it; with `server.DropReply` the answer
is lost and with `server.EndConnection` the connection. The faults of a
[simulated controller](L5X.md#faults) are made with it.

A project from an L5X file fills a `TagServer` by itself:
[Simulated controller](L5X.md#simulated-controller).

Class 0xAC is served: every tag, alias, template, access and constant that
is added or changed, and `Replace`, gives it other values (`ChangeMark`), so
a client's change detection can be tested. A value does not change it.

It is a test tool: no programs, tasks, modes or alarms; who else may read or
write a tag is the application's, through `CheckRead` and `CheckWrite`.
