# Logix projects from L5X files

Package [`l5x`](https://pkg.go.dev/github.com/otfabric/go-ethernetip/l5x)
reads an L5X export of Studio 5000 Logix Designer: the data types and tags of
a project, their external access, and the values at the time of the export.
It needs no controller and no Studio 5000, it does not write L5X files, and
it knows nothing of a running controller. The decisions behind it are in
[ADR 0002](adr/0002-l5x-project-model.md); what the declarations mean for a
controller is in [L5X-MAPPING.md](L5X-MAPPING.md).

```go
p, err := l5x.Parse(file)
if err != nil {
	return err // the file is refused as a whole
}
for _, x := range p.Problems {
	fmt.Println(x.Severity, x.Code, x.Where, x.Msg)
}
for _, t := range p.Tags {
	fmt.Println(t.Name, t.Type, t.Dims, t.Access, t.Value.State)
}
```

## A file, or a part of a project

`Project.Complete` says whether the file is the export of a whole controller.
It needs the file to say so: the target is a controller, `ContainsContext` is
`false`, and nothing is marked as context. Any other file, one that leaves
this open included, is a part: what it does not have may exist in the
controller. In a
whole project a missing alias target is a warning, in a part a note.

`Parse` refuses a file that is not XML in UTF-8, has a schema revision other
than 1.0, or contradicts itself: a name twice in a scope (case does not
count), a type that contains itself, a circle of aliases, a BIT without its
host. A tag or program that is left out keeps its name taken. Everything else that it cannot take over is reported:

| List | Has |
|---|---|
| `Problems` | declarations that are taken over with something unknown |
| `Excluded` | safety programs and tags, and those of a class or kind with no known meaning, each with a `Code`. They are not in the project |
| `Skipped` | how often an element that is not read occurs: routines, tasks, encoded content, forces |

| Problem | Meaning |
|---|---|
| `untested-revision` | an export of a Studio 5000 other than 34.01, 35.00 and 36.00 |
| `context-unknown` | the file does not say whether it contains context, or contradicts itself about it |
| `class-unknown` | the class or the family of a data type is absent or has no known meaning. The external access of all that is in such a type is unknown |
| `access-unknown`, `constant-unknown`, `usage-unknown` | the attribute is absent or has no known meaning; an InOut parameter stands for a tag that is not read |
| `type-not-described` | the file names a type and does not describe it |
| `alias-unresolved` | the target of an alias is not in the file |
| `value-not-understood` | a value is partial or not understood, with the reason |

## Values

A value has a state, and only one that is `Given` is whole:

| State | Meaning |
|---|---|
| `NotGiven` | the file has no value |
| `Given` | everything is there and fits the declaration |
| `Partial` | some elements or members are known; each has its own state |
| `NotUnderstood` | there is something and it is not used; `Reason` says why |

**Nothing absent or not understood becomes a zero.** The accessors (`Int`,
`Real`, `Bool`, `Str`, ...) return false for such a value. The decorated form
and, for strings, the string form are read. A tag that has its value only as
raw data or L5K, which happens for large tags, is `NotUnderstood`. Dates and
times are not read. A value of a predefined type such as TIMER is at most
`Partial`, because the file does not describe the type.

A value is that of the export, not of the controller now, and an attribute of
a force is never taken for it.

## Names and access

`Lookup` follows a name with members, indexes and bits, through aliases, to
the storage:

```go
r, err := p.Lookup("Main", "Speed") // the program first, then the controller
r.Name()     // "Pump.Speed", the storage
r.Access     // the least access on the way
r.Whole      // the same with every member below it
r.Writable() // Read/Write as a whole, and known not to be a constant
```

- An access that the file does not say is `AccessUnknown`, and **unknown
  permits nothing**. The same holds for the constant.
- An alias never has more access than its target.
- The access of an InOut parameter is unknown, whatever is written there: it
  stands for a tag that the caller of the program chooses. The same holds for
  a usage with no known meaning, and for every alias to or with such a usage.
- `Writable` is what the project declares. It is no promise of a controller,
  which has to be asked (`logix.Bind`), and it says nothing about program
  tags being reachable.
- That two names lead to the same storage is what the file says. A controller
  does not tell it.

## Comparison

Package
[`logixproject`](https://pkg.go.dev/github.com/otfabric/go-ethernetip/logixproject)
compares a project that is **required** with another one, or with what a
controller tells. It only reads.

```go
r := logixproject.Compare(required, actual)

lc := logix.NewClient(c, logix.WithExternalAccess())
r, err := logixproject.CompareController(ctx, lc, required)
for _, d := range r.Declarations {
	for _, x := range d.Reasons {
		fmt.Println(d.Kind, d.Name, x.Outcome, x.Code, x.Msg)
	}
}
```

| Outcome | Meaning |
|---|---|
| `Compatible` | what is required is there and agrees |
| `Incompatible` | a difference is certain |
| `Indeterminate` | something that counts cannot be verified. It is not a kind of compatible |
| `Excluded` | outside what is compared: a safety part |

The report has an outcome for each data type, program and tag, and one for
the whole: one `Incompatible` makes it that, else one `Indeterminate` does. A
tag also has the outcome of the types it is made of (`Needs`). What only the
other side has is in `Additional`, each with its kind, and changes nothing.

A `Reason` can be used without its text: `Code`, the `Member` it is about,
what each side has (`Required`, `Actual`: a type, dimensions, an access and so
on), and for something excluded the code of the exclusion (`Exclusion`).
`ReasonCodes`, `l5x.ProblemCodes` and `l5x.ExclusionCodes` list all codes. A
structure of the controller that differs has its name when the comparison read
its template anyway, and else the number of the template (`structure 0x0F83`):
nothing is read only to describe a difference.

Between two projects, a declaration that a **whole** project does not have is
missing for certain. One that a part does not have is `Indeterminate`, and so
is everything in a program that the other project excludes. The
access as declared (`access`) and what is left of it through aliases and
members (`effective-access`) are two reasons.

A controller does not tell everything a project declares. Always
`Indeterminate` are therefore:

| Code | What a controller does not tell |
|---|---|
| `constant` | whether a tag is a constant |
| `member-access` | the external access of a member |
| `alias-target` | that a tag is an alias, and of what. How it lists an alias is not documented, so whatever it lists, or not, is no certain difference |
| `usage`, `kind` | that a program tag is a parameter, for which the same holds; that a tag is produced or consumed |
| `family` | that a type is a string type; and, whatever the controller tells, what a family without a known meaning is |
| `class` | whatever the controller tells, what a class without a known meaning is |
| `missing` | whether a tag that has no external access in the project exists: it is not in the list |
| `type-not-described` | the project names a type and does not describe it |
| `type-not-seen` | a type that no tag shows |
| `change-mark` | whether the tags changed meanwhile, for a controller without class 0xAC |

So a comparison with a controller is hardly ever `Compatible`. A caller who
answers for some of these says so, by code, for every declaration or for one:

```go
o := r.OutcomeAccepting(
	logixproject.Acceptance{Code: logixproject.CodeConstant},
	logixproject.Acceptance{Code: logixproject.CodeMemberAccess},
	logixproject.Acceptance{Code: logixproject.CodeNotDescribed, Name: "TIMER"},
)
```

`type-not-described` is better accepted by name. The file describes a
predefined type such as `TIMER` as little as a type that is missing by
mistake, and there is no list of predefined types here that would tell the
two apart. `Problem.Type` names the type for the same problem of a single
file.

A certain difference cannot be accepted, and the report keeps every reason.
**What is accepted is an assumption, not a verified fact.** It permits no
write and replaces neither the access in the project nor the checks of
`logix.Bind`.

A report in which nothing was compared, of an empty project for example, is
`Indeterminate`, and one of excluded declarations alone `Excluded`.
A compatible project is not the project that runs in the controller; no
source describes how a controller would tell that. A comparison does not
replace the checks of `logix.Bind` before a value is used.

## Fingerprint

`Fingerprint` is SHA-256 over a canonical text of the declarations, written
`l5x1:` and 64 hexadecimal digits. `FingerprintSelection` covers the tags that
a program uses, with the targets of aliases, the excluded ones too, and the
types they need.
`WriteSchema` and `WriteSelection` write the text itself, for a diff. It
starts with `otfabric-l5x-schema`, the version, `complete` or `part`, and
`all` or `selection`, so that neither a part nor a selection has the
fingerprint of a whole project. [ADR 0002](adr/0002-l5x-project-model.md),
point 13, has the format; [an example](../logixproject/testdata/demo.schema)
is a fixture of the tests.

| Changes it | Does not change it |
|---|---|
| names, types, family and class, dimensions, order of members, bits and hosts, hidden | values, descriptions, radix |
| usage, access, constant, kind and target of an alias | upper and lower case |
| programs, excluded tags and programs, something no longer or newly unknown | the order of types, programs and tags |
| whole project or part | the controller's name, type and revision, dates |

Two equal fingerprints say that two files **declare** the same. What is
unknown, not described or excluded in both is **not shown to be the same**:
`Compare` reports it. And a fingerprint is no identity of what runs in a
controller, which has none that a source describes.

## Go code

`GenerateGo` writes a Go package for a project, or for the tags selected:

```go
src, err := logixproject.GenerateGo(p, logixproject.GenerateOptions{
	Package: "plant", Source: "plant.L5X", Tags: []string{"Recipes", "Program:Main.Step"},
})
```

A name selects a tag or a part of one that the project describes. Its case, the
zeros before an index, its place in the list and a repetition change neither
the code nor the fingerprint of the selection: both have the names as the
project declares them. A part that the project does not describe, such as a
member of a TIMER, cannot be checked and is an error; the tag can be selected.

It has the fingerprint, a struct per data type, a constant with the name of
each tag, and a function that binds it:

```go
b, err := plant.BindRecipes(ctx, lc) // *logix.Binding[[2]plant.Recipe]
v, err := b.Read(ctx)
```

The bindings are those of `logix.Bind` with all its default checks: the types
are compared with the controller's templates, a change of the controller ends
the binding, and a tag is written only when the controller lists it as
Read/Write. The code has no offsets, no values and no option to do without a
check. **The access in the project comes on top, and the stricter one counts:**

| In the project | Generated |
|---|---|
| Read/Write for the tag and all members in it, not a constant | `logix.Binding`: reads and writes |
| Read Only for the tag or a member in it; a constant, or not known not to be one; a consumed tag | `logix.ReadBinding`, which has no method to write |
| an alias | `logix.ReadBinding`: nothing establishes at run time what an alias stands for |
| None or not known, for the tag or a member in it | the name only |
| a parameter of a program (Input, Output, InOut, Public), or an alias of one | the name only: how a controller shows it is not documented |
| a structure with a STRING, a TIMER or another type in it that is not user-defined | the name only: 1756-PM020H does not allow it to be accessed as a whole. Its atomic members can be selected (`Batch1.Number`), and the struct can be used with `logix.Bind` and `ByMember` in your own code |
| a hidden member, which holds the bits of others, and what is in one, also by an alias; a name that starts with `__` or `ZZZZZZZZZZ` | the name only: a write would change all bits |
| a type whose class or family is absent or has no known meaning (`Class="User"` with `NoFamily` or `StringFamily` are known), and every part of it | the name only |
| a type the file does not describe, a date or time, an array of more than one dimension, a bit of a number | the name only |

A comment says why a tag has no binding, or none that writes. Doing without a
check is up to the caller, in the caller's code: `logix.Bind[plant.Recipe](ctx,
lc, plant.TagRecipes, ...)`.

A local tag of a program gets a binding like a tag of the controller.
1756-PM020H says that such a tag cannot be accessed directly (page 12), and
the independent implementations do it
([INTEROPERABILITY.md](../INTEROPERABILITY.md)); the binding fails when the
controller does not list the tag.

The same declarations give the same source, whatever the order in the file. A
name keeps its form, with its first letter in upper case (`pump_1` is
`TagPump_1`), so that the code can be searched for the names of the project;
two names that would be one get a number.

## Simulated controller

Package [`logixsim`](https://pkg.go.dev/github.com/otfabric/go-ethernetip/logixsim)
serves a project as a simulated controller, for tests of a client without a
controller:

```go
sim, err := logixsim.New(p)
for _, f := range sim.Report().Findings {
	fmt.Println(f.Kind, f.Name, f.Code, f.LeftOut, f.Msg)
}
srv, err := server.New(server.WithIdentity(sim.Identity()))
sim.Attach(srv)
err = srv.ListenAndServe("127.0.0.1:44818")
```

It has the tags, data types, aliases, external access and constants of the
project, and the values in the file. **It is not the controller**: no logic
runs, it has no modules, and the layout of its structures is a simulated one.
Its identity says that it is simulated and names no vendor. It lets in every
client that reaches it; `server.WithAuthorizer` says who may.

`Report` lists what differs from the project, each with a code
(`FindingCodes`) and the line of the file:

| | Codes |
|---|---|
| Left out: a client does not find it | `no-layout`, `type` (dates and times), `dimensions`, `size` (a tag above 16 MiB, all tags above 64 MiB), `alias` (its target is left out or not described), `no-storage` (an InOut parameter), `name`, `excluded` (safety, and what the reader left out) |
| Served, in another way than the project tells | `value`: the start value is not known in whole. What is not known starts as zero, a zero of the simulation and not of the project. `access`, `constant`: the file does not say, so nobody may access it, or write it |

A tag of a program is served as `Program:Main.Speed`, which 1756-PM020H says a
client does not reach and the independent implementations do.

### Simulated layout

An L5X file has no offsets, and no document has the rules for them. `Rules`
returns those used here, each with the example of the manual or the recording
it was found in; `Layouts` returns the result for each type. They give back,
octet for octet, both complete examples of 1756-PM020H, the ten types in the
recorded download to a 1756-L61, and are not claimed beyond that. **A member
that no example shows is refused, with every type and tag that contains it**:

| Placed | Not placed |
|---|---|
| BOOLs in a hidden SINT; single SINT, INT, DINT, REAL; arrays of them; arrays of BOOL (multiples of 32) | LINT, LREAL, USINT, UINT, UDINT, ULINT, dates and times as members |
| A single user-defined structure, STRING, TIMER or COUNTER in a structure | An array of structures or STRINGs in a structure; CONTROL and other predefined types; types of modules and Add-On Instructions |
| | A member that the file hides and whose name does not start with `ZZZZZZZZZZ` or `__`, or the other way round: a client knows a hidden member by its name, and could write the bits in it past their access |
| | An INT directly after a single SINT at a multiple of 4, which is also where BOOLs end; an array of INT after an odd number of single INTs; an array of SINT that would not start at a multiple of 4 |

As a tag of its own each atomic type but dates and times is served, and an
array of a type with a layout. A template's number and its handle are of
the simulation: how a controller calculates a handle is not known.

### Scenarios

A scenario sets values at given times, in place of the logic:

```go
player, err := sim.Play(logixsim.Scenario{
	Steps:  []logixsim.Step{{At: 0, Set: start}, {At: 10 * time.Second, Set: full}},
	Repeat: time.Minute,
})
err = player.Advance(10 * time.Second) // a test: no waiting, the same each time
err = player.Run(ctx)                  // or in real time
```

`Play` checks every step first against the tags the controller has then: the
names, the types, and that no constant is written. The player is for these
tags. When they are replaced, or a tag, type, access or constant changes, it
has ended: it sets nothing more and returns `logix.ErrChanged`. Call `Play`
again for the new ones. A time above what a `time.Duration` holds is an error.
All values of a step change together. A scenario can set a tag that no
client may access, as logic can. A name is that of the emulation: an element
of an array of BOOL is a bit of a DWORD (`Flags[1].5` for the BOOL 37).

### Faults

A fault makes reads and writes of tags fail, so that a test sees what its
client does and says then:

```go
fault, err := sim.Inject(logixsim.Fault{Kind: logixsim.FaultLostAnswer, Tag: "LineSpeed", Writes: true, Times: 1})
// ... the client writes LineSpeed ...
fault.Hits() // 1
```

| Kind | The write | The client | `logix.OutcomeOf` of this library |
|---|---|---|---|
| `FaultRefuse` | not done | gets `Status`, one that says so | refused |
| `FaultDelay` | done after `Delay` | gets the answer then, if it still waits | written, or unknown |
| `FaultLateAnswer` | done at once | gets the answer after `Delay`, if it still waits | written, or unknown |
| `FaultLostAnswer` | done | gets no answer; the connection stays | unknown |
| `FaultDisconnect` | not done | loses the TCP connection | unknown |
| `FaultDisconnectAfter` | done | loses the TCP connection | unknown |

The last two look the same to a client: it cannot know whether the tag was
written, and must not send the write again by itself.

`FaultRefuse` takes no status that leaves the outcome open: 0x01, 0x06, 0x07,
0x11, 0x1B and 0x22 are refused by `Inject`.

**Connections.** A request that the server received is carried out. With
`FaultDelay` a tag can therefore change after the client gave up, after it
closed its TCP connection, and after the Class 3 connection of the request
timed out. On a Class 3 connection that ended, no answer is sent, and a
request that comes later is not done; the TCP connection and its session go
on. Only a server that closes or ends the TCP connection, and a replaced
project, keep a waiting write from being done.

**Repeats.** After `FaultLostAnswer`, a client may repeat the last request of a
Class 3 connection with the same sequence count, as long as the connection is
open: it gets the answer, and nothing is done twice. This holds for no other
request: not for an earlier one, not after the connection timed out, and not
for an unconnected one, which is done again.

`Tag` selects a tag, by its own name or that of an alias, `Reads` and
`Writes` the requests, `Skip` how many pass first, and `Times` how many it is
for. Several faults can be set; the first one that applies counts. `Delay` is
real time, not that of a scenario. Tag lists, templates and the change mark
are served as ever.

**A second project.** `sim.Load(other)` replaces the project in one step, as a
download would. Faults stay, and `Report` is that of the new project. With the
same project again, the tags have their start values. A player of the old one
sets nothing more: it checks and sets in one step. A binding of a client
(`logix.Bind`) asks for the change mark before and after a write, in requests
of their own, so it depends on the moment, also when the new project has the
same tag with the same type:

| The project is replaced | `Binding.Write` | The new project's tag |
|---|---|---|
| before the first question | `ErrChanged`, not sent | not written |
| between that and the write | `ErrOutcomeUnknown` | written, if name and type still fit |
| while the write waits in a fault or a check | refused, 0x10 | not written |
| after the write | `ErrOutcomeUnknown` | not written |

In each case the binding has ended and writes nothing more. The connections stay; what a
controller does with them is not documented.

**A restart.** Close the server, make another one, `Attach` and listen on the
same address. Clients lose their connections, are refused meanwhile, and have
to register again. The tags keep their values and the change mark, unless
`Load` is called too. What a controller keeps over a restart is not claimed.

## Limits

A file is untrusted input. `Limits` bounds its size, depth, records, names
and text; the defaults ([SECURITY.md](../SECURITY.md#limits-at-a-glance)) are
far above the exports seen. `WithLimits` changes them.
