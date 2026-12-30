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
| `Excluded` | safety programs and tags, and those of a class or kind with no known meaning. They are not in the project |
| `Skipped` | how often an element that is not read occurs: routines, tasks, encoded content, forces |

| Problem | Meaning |
|---|---|
| `untested-revision` | an export of a Studio 5000 other than 34.01, 35.00 and 36.00 |
| `context-unknown` | the file does not say whether it contains context, or contradicts itself about it |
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

## Limits

A file is untrusted input. `Limits` bounds its size, depth, records, names
and text; the defaults ([SECURITY.md](../SECURITY.md#limits-at-a-glance)) are
far above the exports seen. `WithLimits` changes them.
