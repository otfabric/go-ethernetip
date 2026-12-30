# ADR 0002: A controller project from an L5X file, as declarations

- **Status:** Proposed. Nothing in this record is implemented.
- **Date:** 2026-12-30
- **Deciders:** the maintainer
- **Supersedes:** nothing.

## Context

A Logix controller tells a client its tags and the layout of its
structures (`logix.Client.ListTags`, `logix.Client.Template`). It does
that only while it is there. A program for such a controller is often
written without one, and a CI job never has one.

Studio 5000 Logix Designer exports a project, or a part of it, as an L5X
file: XML with the data types, the tags of the controller and of each
program, their access and their values. That file is what a developer
has. The [roadmap](../ROADMAP.md) wants three things from it: a check of
a running controller against the project, Go code, and a simulated
controller.

What is known, and from where ([GAP-ANALYSIS.md](../GAP-ANALYSIS.md),
section 2):

- The reference manual of the format, 1756-RM014, **was not read**:
  Rockwell's literature site refuses automated downloads. This record is
  built on three exports of Studio 5000 34, 35 and 36
  ([testdata/l5x](../../testdata/l5x/README.md)) and on 1756-PM020H for
  the side of the controller. Points that need the manual are marked
  **open**.
- An export says which members a data type has, in which order, and which
  BOOLs share which hidden SINT. It has **no offsets**, no size and no
  structure handle. 1756-PM020H has examples of layouts and no general
  rule ([L5X-MAPPING.md](../L5X-MAPPING.md)).
- A tag in an export has up to three forms of its value. In the export of
  version 35 one REAL is `2.09999990e+000` in the form L5K and `2.1` in
  the decorated form: the forms are not always the same text.
- A value in an export is the value of the project at the time of the
  export. It is no measurement, and no proof of what a controller holds.
- The exports differ: a controller export (`TargetType="Controller"`,
  `ContainsContext="false"`), and a program export
  (`TargetType="Program"`, `ContainsContext="true"`) in which the parts
  that are only there for reference carry `Use="Context"`.

## Decision

### The package

1. **A new package `l5x` in the root module**, with the standard library
   only (`encoding/xml`). It does not import `logix`, `client` or
   `server`, and they do not import it. A file is data: the package does
   no I/O beyond the reader it is given. EDS stays in `eds`: an EDS file
   describes a device, an L5X file a controller project.
2. **It reads, and never writes, an L5X file.**

### What is accepted

3. The root element `RSLogix5000Content` with `SchemaRevision="1.0"`.
   Another schema revision is an error. `SoftwareRevision` is kept and
   reported; a revision for which no export is among the fixtures (today:
   34.01, 35.00, 36.00) is read and reported as **not tested**.
4. **A controller export is a project. Any other export is a part.** The
   kind is taken from `TargetType` and `ContainsContext`, and each
   element keeps whether it was the target or context. A part is never
   presented as a project: a type or a tag that it names and does not
   contain is listed as unresolved, with the place in the file. *Open:*
   the complete list of target types and what each may leave out.
5. Read are: the name, processor type and revision of the controller;
   user-defined data types with all members, the hidden ones too;
   controller tags and program tags of the kinds Base and Alias, with
   data type, dimensions, radix, external access, constant and
   description; the values of point 9; the names of programs, Add-On
   Instructions and modules.
6. **Not read, and counted in the result:** routines, rungs and any
   logic; forces; safety parts (`Class="Safety"`), which are listed as
   excluded; produced and consumed tags beyond their name; encoded
   (source-protected) content; trends, tasks and the configuration of
   modules. Nothing is executed and nothing is guessed from logic.
7. **Limits**, each with a default, an error of its own and a test at
   and over it: the size of the file, the depth of elements, the number
   of types, members, tags, array elements and bytes of values, the
   length of names, the depth of nested types and of alias chains. A
   document type declaration is refused. The input is not trusted.

### The model

8. **One model of declarations.** A project has data types and scopes
   (the controller and each program). A scope has tags. A name is kept as
   written; lookups ignore case, as a controller does. The same name in
   the controller scope and in a program is two tags.
9. **A value has one of three states: given, not given, not
   understood.** Only the decorated form (`Format="Decorated"`) and, for
   string types, the string form are read. A tag with only another form
   is "not understood", with the form as the reason. A tag without data
   is "not given". Neither is ever a zero. *Open:* which form counts when
   two disagree; until 1756-RM014 is read, the other forms are not
   compared and the result says so.
10. **Access is the most restrictive one on the way.** A tag and each
    member have Read/Write, Read Only or None. What a path may do is the
    least of the tag and every member on it. A constant is never written.
    A whole structure cannot be read when a member is None, and cannot be
    written when a member is Read Only or None (1756-PM020H, page 33).
11. **An alias is another name for a piece of storage.** `AliasFor` is
    resolved to a tag, a member, an element or a bit. An alias of an
    alias is followed up to the limit; a circle is an error. The access
    of an alias is the least of its own and of its target. An alias of a
    tag of a module (`Local:1:I.Data.0`) is kept as unresolved, since the
    file does not have that storage.
12. **Declarations and layout are two things.** The model has no
    offsets. A layout is a separate value that says where it comes from:
    - **device**: the templates that a controller gave;
    - **simulated**: calculated by a named set of rules for a simulated
      controller, where each rule names its evidence;
    - none.

    A type with a member that no rule covers has no simulated layout, and
    says which member. No offset is derived in silence, and a simulated
    layout is never called the layout of a controller.
13. **A schema fingerprint**: SHA-256 over a canonical form of the
    declarations that a binding depends on (types with all members and
    bit hosts, tags with scope, type, dimensions, access, constant and
    alias target). Values, descriptions and dates are not in it. It tells
    whether two projects declare the same; it is **no identity of a
    build** of a controller, and no document calls it one.

### What uses the model

14. **Comparison with a controller** takes the model and what the
    controller says (tag list, templates), and gives differences by tag
    and member: missing, another type, other dimensions, another member
    list, another bit host. A project that changed and still fits is
    accepted. The result says "fits", never "the same build".
15. **Generated Go code** has the declarations and typed names, and uses
    the same checked binding as hand-written code. It has no offsets and
    no codec of its own: before the first value it is compared with the
    templates of the device. A name that the project makes read-only gets
    a type without a write.
16. **The simulated controller** takes the model, a simulated layout and
    the values that are given. A tag whose type has no layout, an alias
    without storage and a value that was not understood are left out and
    listed. Its identity says that it is simulated.

## Consequences

- A developer gets Go code and a simulator from the file they have, and
  a difference between project and controller before the first write.
- Code generated from a project cannot be wrong about a layout, because
  it has none. The price is one comparison when a tag is opened.
- A simulated controller can differ in layout from a real one for a type
  that the rules cover badly. Clients read the layout from it, so they
  work; the documents have to say that it is a simulation.
- Types with members outside the rules cannot be simulated at first. The
  list of such members is the worklist for more evidence.
- The open points need 1756-RM014. Until then the package reports what
  it did not compare.

## Alternatives

- **gologix's `l5x` package as a dependency.** Its types are generated
  from a schema file that carries a Rockwell copyright notice, it picks
  the data form by position, and its v0.44.0-beta did not read a
  version 34 controller export here (GAP-ANALYSIS.md, section 4). A dependency is also against hard rule 4.
- **Types generated from that schema file.** Its terms are unknown, and
  it is not ours to pass on. It is not copied into this repository.
- **Offsets calculated in the generator.** Faster at run time, and wrong
  without an error when a rule or the controller differs.
- **L5K or ACD instead of L5X.** L5K is a second text format with the
  same content and less structure; ACD is closed.
- **Everything in `logix`.** `logix` speaks to controllers. A file
  reader in it would give every user of tag services an XML parser.

## Open, for the maintainer

1. The manuals 1756-RM014, 1756-PM004 and 1756-RM094, and
   `TypeEncode_CIPRW.pdf`, as files: this record is amended once they are
   read (points 4 and 9).
2. Whether the three exports may be committed as fixtures, with their
   notices (two MIT, one Apache-2.0).
3. Whether the rules of a simulated layout may start from the examples
   of 1756-PM020H and the recorded templates alone, with every other
   member kind refused until evidence is added.
