# Rockwell Logix tag services

These services are **vendor-specific extensions** of CIP implemented by
Rockwell Automation Logix controllers (ControlLogix, CompactLogix,
GuardLogix) and compatible devices. Generic EtherNet/IP devices do not have
them. They live in package `logix`, apart from the CIP packages.

## Client

`logix.NewClient(doer)` works over a `*client.Client` (unconnected; usually
`WithRoute(cip.ParseRoute("1/0"))` to reach slot 0) or a `*client.Conn`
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

It is a test tool: no programs, tasks, modes or alarms; who may read or
write a tag is the application's, through `CheckRead` and `CheckWrite`.
