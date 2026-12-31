# ADR 0002: A controller project from an L5X file, as declarations

- **Status:** Accepted on 2026-12-30, with the maintainer's amendments, which
  are part of the text below. Points 1 to 12 are implemented by package `l5x`
  but for the simulated layout, 13 and 14 by package `logixproject`, and 15 by
  its `GenerateGo`. The simulated layout of point 12 and point 16 are
  implemented by package `logixsim`, but for the admission of named clients.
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

- The reference manual of the format is 1756-RM014, revision D of September
  2025. Rockwell's literature site refuses automated downloads, so **it was
  not read as a whole here**. The maintainer read two of its pages in an
  index of the document and gave their content: the order in which the forms
  of a value count (page 42), and when the decorated form is left out and
  how forces appear in it (page 46). The extracts of a search engine say the
  same of the order. What is built on these pages says so.
- The rest rests on exports of Studio 5000: three are fixtures
  ([testdata/l5x](../../testdata/l5x/README.md)), ten more in public
  repositories (revisions 30 to 38) were read once. For the side of the
  controller it is 1756-PM020H, accepted by the maintainer as the working
  source. Whether revision I of that manual changes something used here is
  not assessed: it could not be obtained either.
- An export says which members a data type has, in which order, and which
  BOOLs share which hidden SINT. It has **no offsets**, no size and no
  structure handle. 1756-PM020H has examples of layouts and no general
  rule ([L5X-MAPPING.md](../L5X-MAPPING.md)).
- A tag in an export has up to three forms of its value: raw, L5K and
  decorated, in this order. On import each replaces what the one before it
  said, so the decorated form counts most (1756-RM014, page 42). It can be
  absent: a tag with more than 100 KB of decorated data may be exported
  without it (page 46). In the export of version 35 one REAL is
  `2.09999990e+000` in the form L5K and `2.1` in the decorated form.
- A program has local tags and parameters (Input, Output, InOut, Public).
  They differ in who reaches them and in storage: an InOut parameter is
  passed by reference and has no external access of its own (1756-RM094 and
  1756-PM021, by the extracts of a search engine; not read as a whole).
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

   What needs both a project and a controller (points 14 to 16) lives in
   **packages above both**, which import `l5x` and `logix`. Neither of these
   two imports the other, directly or through a third. The first such
   package is `logixproject`: comparison and fingerprint.
2. **It reads, and never writes, an L5X file.**

### What is accepted

3. The root element `RSLogix5000Content` with `SchemaRevision="1.0"`.
   Another schema revision is an error. `SoftwareRevision` is kept and
   reported; a revision for which no export is among the fixtures (today:
   34.01, 35.00, 36.00) is read and reported as **not tested**.
4. **A controller export is a project. Any other export is a part.** The
   kind is taken from `TargetType` and `ContainsContext`, and each
   element keeps whether it was the target or context. A file is a whole
   project only when it **says so**: its target is a controller,
   `ContainsContext` is `false`, and nothing in it is marked otherwise.
   When one of these is absent or has no known meaning, the file is a part,
   and that is reported. A part is never
   presented as a project: a type or a tag that it names and does not
   contain is listed as unresolved, with the place in the file. The list of
   target types is open, and nothing depends on it: a type of export that is
   not known is a part.
5. Read are: the name, processor type and revision of the controller;
   user-defined data types with all members, the hidden ones too;
   controller tags and program tags of the kinds Base and Alias, with
   data type, dimensions, radix, usage, external access, constant and
   description; the declarations of produced and consumed tags, which have
   the same form in an export; the values of point 9; the names of
   programs, Add-On Instructions and modules.
6. **Not read, and counted in the result:** routines, rungs and any
   logic; forces, those written beside a decorated value included; safety
   parts (`Class="Safety"`) and parts of a class or kind with no known
   meaning, which are listed as excluded; what a produced
   or consumed tag is connected with; encoded (source-protected) content;
   trends, tasks and the configuration of modules. Nothing is executed and
   nothing is guessed from logic.
7. **Limits**, each with a default, an error of its own and a test at
   and over it: the size of the file, the depth of elements, the number
   of types, members, tags, array elements and bytes of values, the
   length of names, the depth of nested types and of alias chains. A
   document type declaration is refused. The input is not trusted.

### The model

8. **One model of declarations.** A project has data types and scopes
   (the controller and each program). A scope has tags. A name is kept as
   written; lookups ignore case, as a controller does. The same name in
   the controller scope and in a program is two tags. The same name twice
   in one scope is a contradiction, and the file is refused; **a tag or
   program that is excluded keeps its name taken**. The **usage** of a
   program tag is kept, and a tag of a program is not taken for a parameter
   or the reverse. That a program tag is declared does not say that a client
   reaches it: 1756-PM020H says no (page 12), the references do.
9. **A value has a state: given, not given, not understood, or partial**
   for a structure or an array of which something is known and something is
   not. Only the decorated form and, for string types, the string form are
   read. Raw and L5K are recognised and not read: a tag that has only these
   is "not understood", with their names as the reason. A decorated value
   counts over the other forms, as the format says; a file in which another
   form follows it is not understood. What is absent or not understood is
   **never a zero**, and a partial value never initialises the whole: each
   part keeps its own state. A value of a type that the file does not
   describe is at most partial, because nobody can say what is missing.
10. **Access is the most restrictive one on the way.** A tag and each
    member have Read/Write, Read Only or None. What a path may do is the
    least of the tag and every member on it. A constant is never written.
    A whole structure cannot be read when a member is None, and cannot be
    written when a member is Read Only or None (1756-PM020H, page 33).
    An access that is absent or has no known meaning is **unknown**, never
    Read/Write, and unknown permits nothing. The same holds for the constant.
    The access of an InOut parameter is unknown whatever the file says, and
    so is that of a tag whose usage has no known meaning. This holds along
    the whole way: for a member of it, for an alias of it, and for an alias
    that has such a usage itself.
11. **An alias is another name for a piece of storage.** `AliasFor` is
    resolved to a tag, a member, an element or a bit. An alias of an
    alias is followed up to the limit; a circle is an error. The access
    of an alias is the least of its own and of its target. An alias of a
    tag of a module (`Local:1:I.Data.0`) is kept as unresolved, since the
    file does not have that storage. A controller lists an alias as a tag;
    that its name and type fit **does not show that it shares the storage**
    the file says, and nothing reports it as verified.
12. **Declarations and layout are two things.** The model has no
    offsets. A layout is a separate value that says where it comes from:
    - **device**: the templates that a controller gave;
    - **simulated**: calculated by a named set of rules for a simulated
      controller, where each rule names its evidence;
    - none.

    A type with a member that no rule covers has no simulated layout, and
    says which member. No offset is derived in silence, and a simulated
    layout is never called the layout of a controller.
13. **A schema fingerprint**: SHA-256 over a canonical text of the
    declarations, written `l5x1:` and the digest in hexadecimal. `1` is the
    version of the canonical text. Any change of the text for the same
    declarations is a new version, and fingerprints of different versions
    are not comparable, which is not the same as different. The text of
    version 1:

    - UTF-8, one declaration in a line that ends with LF, fields separated
      by a tab, every field that comes from the file quoted as a Go string in
      ASCII.
      The first line is `otfabric-l5x-schema`, `1`, `complete` or `part`,
      and `all` or `selection`: a part never has the fingerprint of a whole
      project.
    - Names are in lower case, because a controller ignores case. Two names
      that are then equal in one scope are refused by the reader, so none
      are lost.
    - First the types, sorted by name, each with its family and class, since
      a string type and a structure with the same members are not the same;
      after each, its members **in the
      order of the file**, the hidden ones too, with type, dimension, access,
      hidden, host and bit. The order of the members is a part of a type; the
      order of types, programs and tags in the file is not.
    - Then the tags of the controller, then those of each program sorted by
      its name; in a scope sorted by name, with kind, usage, type,
      dimensions, access and constant **as declared**. An alias has its
      target as written and the full name of the storage it leads to, since
      an alias on the way can have less access. The access that is left on
      the way through aliases and members is not written: it follows from
      these.
    - What is not known is written as `unknown`, and an alias that is not
      resolved with its target as written and the word `unresolved`. A type
      that is named and not described has a line `undescribed` that says
      whether it is an instruction, a type of a module or not known; an
      excluded tag or program a line `excluded`. So a file that says less has another
      fingerprint than one that says more.
    - A **selection** of tags has these tags, the targets of its aliases and
      all types they need, directly or not, and a line `selected` for each name. A target that
      the file excludes, or whose program it excludes, has its line
      `excluded` here too, so that it is not taken for one that is absent.
      Its
      fingerprint is never compared with that of a whole project.
    - Not in it: why something is excluded, what the reader skips (logic,
      encoded content), values, descriptions, radix, the name of the controller,
      its processor and revisions, dates, the role in the export, anything
      about the file.

    It tells whether two projects declare the same; it is **no identity of a
    build** of a controller, and no document calls it one. What is unknown,
    undescribed or excluded in two projects with the same fingerprint is
    equally unknown in both, and **not shown to be the same**: the comparison
    of point 14 still reports it as indeterminate or excluded. Fixed vectors
    and a change of each kind of declaration are part of its tests.

### What uses the model

14. **Comparison**, of two projects or of a project with what a controller
    says (tag list, templates), gives an outcome for each declaration and one
    for the whole:

    | Outcome | Meaning |
    |---|---|
    | compatible | what is declared and can be compared agrees |
    | incompatible | a difference is certain: missing in a whole project or in a complete list, another type, other dimensions, another member list, another bit host, a hidden tag that is listed |
    | indeterminate | it cannot be verified: the target of an alias, the access of a single member, a constant, an access that is unknown on one side, a type that is not described, a declaration that is missing where one side is a part |
    | excluded | outside what is compared: safety parts, tags of modules |

    It has a direction: one side is **required**, the other **actual**.
    What only the actual side has is listed as additional and changes no
    outcome. A tag that the project declares without external access is not
    in the list of a controller, and neither is one that does not exist:
    not listed is then indeterminate. What a controller lists for an alias
    or a parameter is not documented, so nothing that is listed there, or not
    listed, is a certain difference, and neither is a difference in a
    structure that only such a tag shows. A type that a base tag shows to
    differ does differ, for everything made of it. Of a program that the
    actual project excludes nothing is known, and so of none of its tags. A
    comparison in which nothing was compared is not compatible: that the tags
    of a controller did not change meanwhile makes it consistent, no more.

    Declared and effective access are compared and reported apart: the first
    is what stands beside a name, the second what is left through aliases
    and members.

    One incompatible declaration makes the whole incompatible; without one,
    an indeterminate declaration makes it indeterminate. **Indeterminate is
    never reported as compatible**, and what was not compared is listed. A
    controller never tells whether a tag is a constant or what a member
    permits, so a comparison with one is indeterminate at best. A caller can
    answer for named reasons and ask for the outcome that leaves
    (`Report.OutcomeAccepting`); the report keeps them, and a certain
    difference cannot be accepted. What is accepted is an assumption and no
    verified fact: it never authorises a write, and neither generated code
    nor a command uses it to pass the checks of a binding or the access in
    the project. A
    project that changed and still fits is compatible: the result never says
    "the same build".
15. **Generated Go code** has the declarations and typed names, and uses
    the same checked binding as hand-written code (`logix.Bind`) with its
    defaults: the checks of the type, of changes and of the external access.
    It never opts out of one. It has no offsets and no codec of its own. The
    access in the project comes on top: a name without Read/Write, or with an
    access that is unknown, gets a type without a write, and so does a
    constant. **An alias gets no write** until it can be established that it
    is safe. A tag of a program gets a binding only where the access to it is
    established; else its declaration alone is generated.
    What this means in the code:

    - A binding without a write is a type of its own (`logix.ReadBinding`),
      so that a write does not compile.
    - A name with a part that has no access, or an unknown one, has its
      constant and no binding.
    - A structure with a type in it that is not user-defined, STRING
      included, has no binding: `logix.Bind` refuses it as a whole
      (1756-PM020H, page 43), and its alternative `ByMember` does not demand
      every member. The generator does not choose that for its user.
    - Access is taken as established for a tag of a program with no usage or
      the usage Local, by the independent implementations of the interop
      suites and against page 12 of the manual, and not for a parameter.
      `Bind` still has to find the tag in the controller's list.
    - A hidden member has no binding, by its own name or by an alias, and
      neither has anything in a type whose class or family has no known
      meaning. For the latter package `l5x` already gives the access as
      unknown.
    - A selection is checked against the declarations and then forgotten:
      only names of the project are written. A part that the project does
      not describe is an error, also for the fingerprint of a selection.
    - Text of a file or a caller is written into comments by one function,
      which escapes all that is not printable ASCII.

16. **The simulated controller** takes the model, a simulated layout and
    the values that are given. A tag whose type has no layout, an alias
    without storage and a value that was not understood are left out and
    listed. Its identity says that it is simulated. With a project it admits
    only the clients that are named; `ethernetipctl adapter` without one
    keeps its behaviour. The layout rules start from the examples of
    1756-PM020H and the recorded templates, in M3; a member kind without
    evidence is refused.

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
- A comparison often ends as indeterminate, because a controller does not
  tell what an alias stands for or what a member permits. That is less
  pleasant than "fits", and true.
- Without the whole of 1756-RM014, an element or attribute that no export
  showed is not known. The package counts what it skips, so that this is
  seen.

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

## Decided by the maintainer on 2026-12-30

1. 1756-PM020H from the pinned module is accepted as the working source.
2. The three exports are committed after a check of their licences, notices
   and content ([testdata/l5x](../../testdata/l5x/README.md)). The schema file
   with a Rockwell copyright notice is not copied.
3. Simulated layouts start from the evidence there is, in M3, and refuse what
   it does not cover.
4. M2 is four pull requests: the reader; comparison and fingerprint; Go code;
   the commands of ethernetipctl. Simulation and layouts are not in it.

Open: 1756-RM014, 1756-PM021, 1756-RM094, revision I of 1756-PM020 and
`TypeEncode_CIPRW.pdf` as files, to check the points above against the whole
text.
