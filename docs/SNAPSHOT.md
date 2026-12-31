# Snapshots of Logix tags

Package [`logixsnapshot`](https://pkg.go.dev/github.com/otfabric/go-ethernetip/logixsnapshot)
saves the values of chosen tags of a controller in a file and compares two
of them. Why it is as it is: [ADR 0003](adr/0003-logix-snapshots.md).

```go
s, err := logixsnapshot.Take(ctx, c, logixsnapshot.Options{Tags: []string{"LineSpeed", "Program:Main.Recipe"}})
err = s.Write(f)                          // one text for one state
before, err := logixsnapshot.Parse(older) // checks everything
report, err := logixsnapshot.Compare(before, s)
```

## What a snapshot is, and is not

- **Not of one instant.** The program of the controller runs between two
  requests, and the manual does not promise that it waits within one. Each
  tag has the time before its first request and after its last answer. Two
  tags in one snapshot, or two members of one structure, can be from
  different scans.
- **Read only.** `Take` sends reads. The package has no way to write a
  snapshot to a controller.
- **No backup of a project.** It has the tags you named: no logic, no
  configuration, no tags that a client cannot see.
- **No proof of what a controller runs.** The identity of the device and the
  fingerprint of a project file are notes. Two controllers of one project
  have different serial numbers, and one controller can run another project
  tomorrow.
- **No image of memory.** It is lossless for the logical values of the types
  [below](#the-file-version-1): every bit of a value that has a name comes
  back. Padding and other octets without a name are left out.
- **Not protected.** The strict form finds mistakes and no manipulation. A file
  that somebody changed, and that is in order, is accepted: sign it or keep its
  checksum when that matters.

`Take` fails, and there is no snapshot, when the tags of the controller
changed during the collection (class 0xAC), when it gives another identity at
the end than at the beginning, or when the connection was opened again: the
error matches `logix.ErrChanged`. A controller without class 0xAC cannot tell
whether its tags changed; the snapshot says so (`ChangesTold`, `"changes":
"not-told"`), as it does for one that is locked and tells only that. One that
begins to tell during the collection may have ended a download: that is a
change too. A change that ends as it began between the two looks cannot be
seen.

Whether the connection was opened again is seen only when the `client.Doer`
tells: `Take` compares its `Session()` and `LocalAddr()`, which a
`*client.Client` has. A `*client.Conn` has neither, and does not outlive its
session. A `Doer` of your own that connects again by itself, or that wraps a
client without these two methods, does so unseen: the change mark and the
identity are then all that `Take` can go by.

## What is read

A name is a tag (`LineSpeed`), a tag of a program (`Program:Main.Step`), an
element (`Fans[2]`, `Grid[1,2]`) or a member (`Pump.Limit.High`), without
regard to case. Its indices are written without spaces and leading zeros,
whether the tag is there or not. Of an array of BOOL only the whole is read, and of a number
no single bit. Nothing is selected for you: there is no "all tags".

A structure is asked for as a whole where 1756-PM020H allows that. A
predefined or Add-On type, one that contains such a type, and one with a
member that has no external access are asked for member by member. The
members then have values, but for those that the controller refuses.

What cannot be read is in the snapshot with the reason, and does not
hold back the rest:

| Code | |
|---|---|
| `refused` | The controller answered with an error; the CIP status is next to it |
| `not-listed` | The controller does not list the tag. A tag that does not exist and one without external access look the same |
| `no-member` | The tag is there, and has no such member or element. A STRING is one value here: `Text.LEN` and `Text.DATA` are not read by themselves |
| `system` | A tag of the controller itself, which is not to be accessed |
| `type` | A type that has no form in version 1 (the time types of newer firmware), or a definition that contradicts itself: a structure that cannot be decoded, is nested more than 32 deep or has the name of another one with other members, or a tag that is listed twice |
| `size` | More than 65535 elements, which one request cannot name, or an array of BOOL with more than 262144. Take the elements of an array of another type by themselves. Or a name with its members that does not fit in the 255 words of a CIP path |
| `mismatch` | The answer has another type or size than the controller lists |

With `Options.Project` the snapshot has the fingerprint of that project, and
for each tag how its declaration compares with the controller
([comparison](L5X.md#comparison)). It changes nothing of what is read.

## The file, version 1

JSON in UTF-8, of printable ASCII only. A state has one text: writing what
was read gives the same file, and two snapshots of the same state, taken with
the same names, differ in their times only. A name is written as the controller
writes it; what the controller does not list of it stays as the caller wrote it,
upper and lower case included. `Parse` accepts exactly that form, white space aside: a file
with an unknown field, a field twice or in another place, or a value written
in another way is refused. So is one that contradicts itself, such as a tag
that is `not-listed` and has a type.

```json
{
  "format": "otfabric-logix-snapshot",
  "version": 1,
  "started": "2026-12-31T14:51:04.594897Z",
  "finished": "2026-12-31T14:51:04.595867Z",
  "changes": "none",
  "controller": {"vendor": 1, "device_type": 14, "product_code": 166, "major": 36, "minor": 11, "serial": "0x00C0FFEE", "name": "1756-L83E/B"},
  "project": {"fingerprint": "l5x1:…", "complete": true},
  "types": [
    {"name": "Motor", "members": [
      {"name": "Speed", "type": "REAL"},
      {"name": "Hours", "type": "LINT"},
      {"name": "Alarms", "type": "BOOL", "elements": 32}
    ]}
  ],
  "tags": [
    {
      "name": "Motors",
      "type": "Motor",
      "dims": [2],
      "access": "read-write",
      "from": "2026-12-31T14:51:04.595589Z",
      "to": "2026-12-31T14:51:04.595712Z",
      "project": {"outcome": "indeterminate", "codes": ["constant"]},
      "value": […]
    }
  ]
}
```

| Field | |
|---|---|
| `started`, `finished`, `from`, `to` | UTC in microseconds. `started` ≤ `from` ≤ `to` ≤ `finished` for every tag, or the file is refused |
| `changes` | `none`: the controller tells changes of its tags and there was none. `not-told`: it does not tell |
| `controller` | The Identity object; not there when the device gave none |
| `project` | Only with a project. The fingerprint is `version:sum`; two of different versions cannot be compared |
| `types` | The structures that the tags are made of, and no other, by name, with their members in the order of the template. Hidden members are not there. `elements` is there for an array |
| `tags` | By name. `type` is not there when it is not known, `dims` for a single value. `project` is there for each tag or for none |
| `access` | `read-write`, `read-only`, `none`, or `unknown` when the controller does not tell |

The clock of the computer is read once, for `started`. The other times are
`started` and what a steady clock measured since, so that they stay in order
when the clock is set meanwhile. When it was wrong at the start, all times are
wrong by the same amount. Time that the computer spends asleep may not be
counted.

Values:

| Type | Form | Examples |
|---|---|---|
| BOOL | `true` or `false`; an array has a multiple of 32, as on a controller | |
| SINT, INT, DINT, USINT, UINT, UDINT, DWORD | a number. There is no array of DWORD: it is one of BOOL | `-12` |
| LINT, ULINT | a string: many programs read a JSON number as a 64-bit float and lose digits above 2^53 | `"9223372036854775807"` |
| REAL, LREAL | a string with the shortest decimal number that gives the same bits | `"0.1"`, `"1e-45"`, `"-0"`, `"+Inf"`, `"-Inf"`, `"NaN:7FC00000"` with all the bits |
| STRING | its characters: printable ASCII as it is, `$$` for a dollar, `$` and two hexadecimal digits for any other octet | `"Line 1"`, `"5$$"`, `"$0D$0A"` |
| A structure | an object with every member | `{"Speed": "1.5", …}` |
| An array | a list, the last index counting fastest; an array of BOOL (DWORDs on the network) has one entry for each BOOL | `[0, 1, 2]` |
| Not read | an object with the reason; no name of Logix has a `$` | `{"$unreadable": "refused", "status": "0x0F"}` |

A STRING keeps what is behind its length. `"ab$[636465]"` is `ab` and
then, beyond the length, the octets 63 64 65; zeros at the end are left out.
A length that cannot be one, below 0 or above 82, is written with all
octets: `"$[-1:6162]"`.

What is not in the file: the octets of a structure that belong to no
member, and the number in the octet of a BOOL tag, of which only zero or not
is kept.

Limits, for writing and reading alike: 32 MiB, 4096 tags, 4096 types with
65536 members together, types nested 32 deep, and 262144 values, where a
structure and an array count as one more. A member has a name of at most 40
characters, a tag (with its members and indices) and a type one of 1024. A tag
has at most 256 codes of a project, and a dimension or a length is at most
2147483647, on a 32-bit platform and on any other. Above a limit there is an
error that matches `ErrLimit` (`ErrFormat` for nesting, names, dimensions and
lengths), never a part of a snapshot.

`Write` and `Parse` have the same checks: what one accepts, the other does. The
files in [`logixsnapshot/testdata/v1`](../logixsnapshot/testdata/v1) are of version 1, were written by hand
and stay: every release reads them.

## Comparison

`Compare(before, after)` asks no controller. A snapshot that a program put
together and that `Write` would refuse is an error and has no report. It answers four questions, each
by itself:

| | Answers | |
|---|---|---|
| `Schema` | compatible, incompatible, indeterminate | Do the types, dimensions, members and the external access of the tag agree? |
| `Values` | equal, changed, indeterminate | Do the values that both have agree, bit for bit? |
| `Identity` | same, different, unknown | Did the devices give the same vendor, type, product code and serial number? |
| `Project` | same, different, unknown | Were the named project files of the same fingerprint? |

What is not known does not agree, even when it is not known in both. When
neither snapshot has the external access of a tag, as from older firmware, its
schema is `indeterminate` and its values can still be `equal`. The access of a
single member is in no snapshot, since a controller does not tell it, and
`compatible` says nothing about it.

Equal values do not show that the types agree, and neither shows that it is
the same controller or the same project. `Identity` and `Project` change no
outcome.

Each tag has one outcome, the first that applies:

| Outcome | |
|---|---|
| `missing`, `added` | The controller lists the tag in one snapshot and says in the other that it does not |
| `incompatible` | Another data type, dimensions, members or access, or a member or element that only one of them has. Values that can be compared are compared all the same |
| `changed` | The types do not differ, and a value does |
| `unreadable` | No difference was seen, and one of the two has a value that could not be read |
| `indeterminate` | No difference was seen, and it cannot be told: only one of the two took the tag, the controller lists it in neither, or not in one and refused its list in the other, or its access is not known in one or in both |
| `equal` | Everything is there and the same |

As a whole, a comparison is `different`, `indeterminate` or `equal`. It is
`equal` only when every tag is.

- Values are equal when their bits are. There is no tolerance: `-0` is not
  `0`, and a NaN equals a NaN with the same bits.
- Names are compared without regard to case. The order of the members of a
  structure is not compared.
- When a structure has other members, those that both have, with the same
  type, are compared; the values as a whole are then not `equal`.
- `Report.Types` says once what differs in a structure, however many tags
  have it.
