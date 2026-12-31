# An L5X project and what a controller says

How the declarations of an L5X export relate to what a Logix controller
tells a client: the tag list of the Symbol object and the templates of
the Template object, which package `logix` reads. It belongs to
[ADR 0002](adr/0002-l5x-project-model.md) and is the base of the
comparison between a project and a controller. The column of the file is
what package [`l5x`](L5X.md) reads; the comparison is that of package
[`logixproject`](L5X.md#comparison).

Each line says how far the relation is established:

- **Verified**: an official document says it, with the page of
  1756-PM020H (March 2022), or a recording of a real device shows it.
- **Seen**: three exports of Studio 5000 show the L5X side
  ([testdata/l5x](../testdata/l5x/README.md)).
- **As the maintainer read it**: pages 42 and 46 of the L5X manual,
  1756-RM014D (September 2025), in an index of the document. The manual as a
  whole was not read here.
- **As the references do**: independent implementations agree, no
  official source.
- **Unknown**: no source. Nothing is derived.

## Tags

| In the L5X file | From the controller | Relation | State |
|---|---|---|---|
| `Tag Name` in the tags of the controller | Symbol attribute 1 | The same name | Verified, page 36 |
| `Program Name`, and the tags in it | A symbol `Program:<name>` with the system bit, and a tag list of its own behind it | The same names | The symbol of a program in the list: verified, page 41. Access to its tags: as the references do; page 12 says that such tags cannot be accessed directly |
| `DataType` of an atomic type | Symbol type, bits 0 to 11: the type code | By the table of type codes | Verified, pages 11 and 42 |
| `DataType` that names a user-defined type | Symbol type with bit 15: bits 0 to 11 are a template instance. The name of that template, up to the `;` | The names are equal | Verified, pages 42, 48 and 49. The instance number exists only in the controller and follows no order |
| `Dimensions` | Symbol type, bits 13 and 14: how many dimensions. Their sizes are in attribute 8 | Equal | The bits: verified, page 42. Attribute 8: as the references do |
| `DataType="BOOL"` with `Dimensions="32"` | A DWORD array | 32 BOOLs are one DWORD | Verified, page 49 |
| `ExternalAccess="None"` | The tag is not in the list and cannot be accessed | — | Verified, pages 12 and 40 |
| `ExternalAccess="Read Only"` | A write is refused. Which attribute of the symbol says it, and which status a write gets | — | The refusal: verified, page 33. The attribute and the status: unknown (enip serves an attribute and answers 0x0F) |
| `Constant="true"` | Nothing in 1756-PM020H | — | Unknown |
| `TagType="Alias"` with `AliasFor` | A symbol like any other | The list does not say that it is an alias, nor of what | That it is listed: verified, page 41. Its type in the list: unknown |
| A tag of a module (`Local:1:I`) | A symbol with a colon in its name | The same name | Verified, page 43. Not to be accessed as a whole |
| `Data Format="Decorated"` | The value that Read Tag returns | The value of the project when it was exported, not of the controller now | Seen |
| `Data Format="L5K"`, and `Data` without a format (raw) | The same value in another form | The forms can differ in digits. They count in the order raw, L5K, decorated: a decorated value replaces the others. `l5x` reads the decorated and the string form only | The digits: seen. The order: as the maintainer read it, page 42; the exports seen have the forms in this order |
| No decorated data | — | It may be left out for a tag with more than 100 KB of it: the value is then not known, which is not zero | As the maintainer read it, page 46 |
| Attributes of a force beside a decorated value | — | Not the value of the tag: never read, and counted | That they can be there: as the maintainer read it, page 46. No export seen has one; every attribute that starts with `Force` is taken for one |
| `Usage` of a tag in a program | Nothing in 1756-PM020H | Input, Output, InOut and Public are parameters; Local, or no usage, is a local tag. An InOut parameter is passed by reference and has no storage and no external access of its own | The words: seen. The meaning: 1756-RM094 and 1756-PM021 by the extracts of a search engine, not read as a whole. Whether a client reaches a parameter: unknown |

## Data types

| In the L5X file | From the controller | Relation | State |
|---|---|---|---|
| `DataType Name`, `Class="User"` | The name of the template, before `;n` | Equal | Verified, pages 48 and 49 |
| The order of `Member` elements | The order of the member records | In the example of the manual the host comes first and the members follow as declared | Seen, and one example on page 48. No general statement |
| A member of an atomic type | A record: info 0, the type code, an offset | By name | Verified, page 47 |
| `Dimension="n"` of a member | Info is n, and the type has the array bit | Equal | Verified, pages 47 and 48 |
| `Hidden="true"`, a SINT named `ZZZZZZZZZZ…` | A record of a SINT with that name: the host of BOOLs | The same name | Verified, pages 48 and 49. `logix.Member.Hidden` knows it |
| `DataType="BIT"` with `Target` and `BitNumber` | A record of a BOOL: info is the bit, the offset is that of the host | `Target` is the host, `BitNumber` the info | Verified, pages 47 to 49 |
| A member of a user-defined type | A record with bit 15 and a template instance | By the name of that template | Verified, page 43 (nested structures) |
| A member of STRING | A record that names the template of STRING | LEN and DATA | Verified for a STRING tag (run). In a structure: seen |
| `Family="StringFamily"` | A structure with a DINT `LEN` and a SINT array `DATA` | A string type of the user | Seen; page 37 says that such types may be made |
| — | The **offset** of each member | Not in the file | **Unknown** from the file. Two complete examples: pages 48, 50 and 62 |
| — | The **size** of the structure (attribute 5) | Not in the file | **Unknown** from the file |
| — | The **structure handle** (attribute 1) | Calculated from the members; not unique | **Unknown** from the file. Page 34 names a document that was not read |
| `ExternalAccess` of a member | Whether the whole structure may be read or written | The least access of all members | Verified, page 33 |
| TIMER, COUNTER, CONTROL and other predefined types | Templates that exist; whole access is advised against | By member name | Verified, pages 33 and 37. The templates of TIMER and COUNTER are in a recording of a 1756-L63 (class A) |
| Add-On Instructions, module-defined types | Templates whose name, or whose first member, starts with `__` or contains a colon | Names only | Verified, page 43. No layout |

## What follows

1. **A project and a controller are compared by names, types, dimensions,
   member lists and bit hosts.** Offsets, sizes, handles and template
   instances come from the controller and are never expected from the
   file.
2. **A handle that is equal proves nothing** (page 34). The comparison
   reads the template.
3. **A layout calculated from a file is a simulation.** The two examples
   of the manual and the recorded templates are its test vectors
   ([the rules](L5X.md#simulated-layout), package `logixsim`). The recorded
   templates show a structure in a structure and the end of a structure.
   Rules for anything else need evidence first: 64-bit and unsigned
   members and arrays of structures are not shown by a complete example,
   nor is an INT after a single SINT: in the manual's example an array of
   INT leaves out three octets there, and whether that is because it is an
   array or because it follows the SINT cannot be told.
4. **An alias exists only in the file.** A client of a controller sees a
   tag. The comparison looks at its type and access, and reports a
   difference as indeterminate: how a controller lists an alias is not
   documented. It cannot check that the two share storage.
5. **A tag that the file hides is not in the list**, and one that does not
   exist is not either: the comparison reports it as indeterminate. The
   access of a listed tag is attribute 10 of the Symbol object, whose values
   are those of two independent clients and of no Rockwell source
   ([LIMITATIONS.md](LIMITATIONS.md)). `logix.Bind` relies on the same.
