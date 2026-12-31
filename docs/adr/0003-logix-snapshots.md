# ADR 0003: Snapshots of Logix tag values, as a file

- **Status:** Proposed on 2026-12-31. On the same day the maintainer approved
  the direction, subject to amendments: they are in points 4, 5, 8, 9, 11, 12
  and 13. Implemented by package `logixsnapshot` and not released.
- **Date:** 2026-12-31
- **Deciders:** the maintainer
- **Supersedes:** nothing.

## Context

Milestone 4 of the [roadmap](../ROADMAP.md) saves the values of chosen tags
of a controller, to compare them later. The maintainer's terms are that a
snapshot is versioned, deterministic, typed and lossless, that it never
passes for one instant, and that nothing of it is ever written back. Once
files are kept, their format is hard to change. The rest of the API can still
change before v1.0.0.

What is known:

- The values of several tags are not of one instant: the program runs
  between two requests, and 1756-PM020H does not promise that it waits within
  one.
- A controller says whether its tags changed (class 0xAC, `logix.ChangeMark`).
  A target may not have it.
- JSON numbers are read as 64-bit floating point by many programs: a LINT
  above 2^53 loses its last digits, and JSON has no NaN and no infinity.
- A structure has octets that are no member: padding, unused bits, hidden
  hosts. They have no name, and a controller gives them no meaning.

## Decision

1. **A new package `logixsnapshot`** in the root module, above `logix` and
   `logixproject`, with the standard library only. It reads and writes the
   format from an `io.Reader` and to an `io.Writer`; files are the caller's.
2. **It only reads from a controller.** There is no restore, no write and no
   reconciliation here. That would need a record of its own.
3. **JSON, `"format": "otfabric-logix-snapshot"`, `"version": 1`.** A reader
   refuses another version. A field more, or another text for the same value, is
   a new version.
4. **One state has one text.** The order of the fields is fixed, tags and types
   are sorted by name, names are written as the controller writes them, and
   times are UTC in microseconds. A file is accepted only when writing what was
   read gives the same text again, white space aside. That refuses duplicate
   and unknown fields, and any value in another form than the one below. A
   state that contradicts itself is refused too, such as a type that no tag has.
   **This is a form and no protection.** It finds no manipulation: a file that
   somebody changed and that is in order is accepted. Whoever needs to know that
   a file is the one that was written signs it or keeps its checksum.
5. **Every value has a type, and every type one form:**

   | Type | Form |
   |---|---|
   | BOOL | `true`, `false` |
   | SINT, INT, DINT, USINT, UINT, UDINT, DWORD | a number. A DWORD is the control word of a TIMER, for example; an array of DWORDs is one of BOOL, and refused in any other form |
   | LINT, ULINT | a string with the decimal number |
   | REAL, LREAL | a string with the shortest decimal that gives the same bits; `-0`, `+Inf`, `-Inf`, and `NaN:` with all bits in hexadecimal |
   | STRING | a string: printable ASCII as it is, `$$` for a dollar, `$0D` for any other octet. Octets after its length that are not zero follow as `$[…]`, and a length that is not one is written as `$[length:octets]` |
   | A structure | an object with the members in the order of the template |
   | An array | a list, the last index counting fastest |

   The format is lossless for the logical values of the types in this table: the
   bits of every value that has a name come back. It is no image of the memory
   of the controller. The octets that are no member are left out on purpose,
   and a BOOL is one of two states.
6. **The definitions of the structures are in the file**: name, and the name,
   type and size of each member. Offsets, handles and template numbers are not:
   they say how a value was sent and not what it is.
7. **What could not be read is there and says why**, at its place:
   `{"$unreadable": "refused", "status": "0x0F"}`. A `$` is in no name of
   Logix. A tag that the controller does not list is `not-listed`, which is
   also what a tag without external access looks like.
8. **Each tag has the time before its first request and after its last answer.**
   They are in order: started ≤ from ≤ to ≤ finished, for every tag, and
   writing and reading refuse anything else. The clock of the computer can be
   set during a collection, by NTP for example. So it is read once, at the
   start, and the other times are that one and what a steady clock measured
   since. A clock that was wrong at the start makes all times wrong by the same
   amount, which nothing here can tell.
9. **A change during the collection gives no snapshot.** The change mark, the
   identity and the connection are looked at before and after. When the
   controller has no change mark, or is locked and tells only that, the file
   says `"changes": "not-told"`. A mark that is there at the end and was not at
   the beginning is a change: a controller has none during a download.
   **A new connection is seen only when the `client.Doer` tells.** `Take` asks it
   for the session and the local address, which `*client.Client` has. A
   `*client.Conn` has neither, and ends with its session. A `Doer` that a caller
   wrote, or that wraps a client and does not pass both on, can connect again
   unseen. The change mark and the identity are then what is left.
10. **The identity of the device and the fingerprint of a project are notes.**
    The fingerprint is that of the file that the caller named, with the outcome
    of the comparison for each tag. Neither says that the controller runs that
    project.
11. **A comparison keeps four questions apart**: whether the types agree, whether
    the values are equal, whether the identity is the same, and whether the
    fingerprints are. The last two change no outcome. **What is not known does not
    agree, even when it is not known in both**: a tag whose external access
    neither snapshot has is indeterminate in its schema, and equal in its values
    when they are. Values are equal when their
    text is, so by their bits: there is no tolerance, `-0` is not `0`.
12. **Limits**: 32 MiB for a file, 4096 tags, 4096 types with 65536 members
    together, 262144 values, structures nested 32 deep, 40 characters for the
    name of a member and 1024 for that of a tag or a type, 256 codes of a project
    for a tag, and 2^31-1 for a dimension or a length, on every platform. Beyond
    one of them there is an error and no snapshot, never a part of one.
13. **What is written can be read.** `Write`, `Parse` and `Compare` have one set
    of checks, so that none accepts what another refuses, and what `Take`
    returns passes them. Files of version 1 that were
    written by hand are in `testdata/v1` for good, with their checksums in the
    test: every release has to read them, and to write them again octet for
    octet as long as it writes version 1.

## Consequences

- A diff of two files is readable, and only times differ between two
  snapshots of the same state that were taken with the same names. A name, or
  the part of it, that the controller does not list is written as the caller
  wrote it.
- A file that another program wrote again with its fields in another order is
  refused. That is the price of point 4. A value that a person changed in its
  own form is not.
- A program that needs a number has to parse the strings of LINT, ULINT, REAL
  and LREAL.
- Types whose form is not known (the time types of newer firmware) are
  `$unreadable` with the reason `type` until a version has a form for them.

## Alternatives

- **The octets as the controller sent them, in hexadecimal.** Lossless at once,
  unreadable for people, and useless without the templates of the moment.
- **Both the octets and the values.** Two truths in one file, which can
  contradict each other.
- **JSON numbers for everything.** Loses 64-bit integers in many programs, and
  has no form for NaN and infinity.
- **CSV.** No types, and no structure.
