# L5X fixtures

Controller projects in the L5X format of Studio 5000 Logix Designer, for
the tests of package [`l5x`](../../docs/L5X.md).

The notices are in [THIRD_PARTY_NOTICES.md](../../THIRD_PARTY_NOTICES.md).

## In this directory

| File | Origin | Licence |
|---|---|---|
| [otfabric_demo_controller.L5X](otfabric_demo_controller.L5X) | **Written by hand for this repository on 2026-12-30.** Studio 5000 did not export it and it was never imported into Studio 5000 | MIT, as the repository |
| [ra_logix_cicd_controller_v36.L5X](ra_logix_cicd_controller_v36.L5X) | Export of Studio 5000, [unchanged](#exports-of-studio-5000) | MIT |
| [gologix_program_v35.L5X](gologix_program_v35.L5X) | Export of Studio 5000, [unchanged](#exports-of-studio-5000) | MIT |
| [acd_controller_v34.L5X](acd_controller_v34.L5X) | Export of Studio 5000, [**changed here**](#exports-of-studio-5000): two attribute values replaced | [Apache-2.0](LICENSE-Apache-2.0.txt) |

`otfabric_demo_controller.L5X` (SHA-256
`85001ed6c11b754b3bdee159efe8b78cde016c2f0e606a93d8428b0bad5ec6f1`) is a
controller export in form: `TargetType="Controller"`,
`ContainsContext="false"`. It says software revision 35.00, because its
elements and their order are copied from what the three exports below
show. It has only the decorated form of values (`ExportOptions="NoRawData
DecoratedData"`); the exports of Studio 5000 that were seen carry the
form L5K as well.

| It has | Where |
|---|---|
| Two user-defined types, one in the other | `Limits`; `Motor` with a member `Limit` of type `Limits` |
| BOOLs on a hidden host | `Motor.Running` and `Motor.Faulted`, bits 0 and 1 of `ZZZZZZZZZZMotor1` |
| Members with restricted access | `Motor.Faulted` and `Motor.Hours` are Read Only |
| A STRING and an array in a structure | `Motor.Name`, `Motor.Hours` (INT, 4 elements) |
| Controller tags with values | `LineSpeed` 1200, `Setpoint` 12.5, `Totals` 10, 20, 30, `Label` "Line 1", `Pump`, `Fans` (two of `Motor`) |
| A constant | `MaxSpeed` 3000 |
| Tags with restricted access | `Produced` Read Only, `Secret` None |
| Aliases | `PumpSpeed` of a member, `PumpFaulted` of a bit that is Read Only, `FirstTotal` of an array element with a narrower access of its own |
| A program with a name that the controller scope has too | `Main`: `LineSpeed` is an INT with the value 7 there |
| A program tag that is hidden, and an alias into the controller scope | `Main.Hidden`, `Main.Speed` |

Checks made when it was written, both on this file as committed:

- `xmllint --noout`: well-formed.
- It validates against the schema file `RSLogix5000_V35.xsd` that the
  module `github.com/danomagnum/gologix@v0.44.0-beta` carries (SHA-256
  `2e142a0f9ccfc44b748422c71e330a16f6f3c6497ca41ef8c79b0323c069dec4`).
  That file has a Rockwell copyright notice and is **not in this
  repository**, so the check cannot run in CI. It is a check of the
  element order, and no proof that Studio 5000 would import the file.

What it does not have: arrays of more than one dimension, values in the
form L5K, produced and consumed tags, Add-On Instructions, safety parts.
The tests write small files for these.

## Exports of Studio 5000

| File | Source, revision | SHA-256 of the file here | Shows |
|---|---|---|---|
| `ra_logix_cicd_controller_v36.L5X`: controller, version 36.00, 1756-L85E | [RockwellAutomation/ra-logix-cicd](https://github.com/RockwellAutomation/ra-logix-cicd) `de14d4ac87d5295b2380cce441ed581d1930947f`, `1-production-files/L5Xs/ExampleForCICD_L85E.L5X` | `d39622b04aa02c0c152faf02c076cea0f06aff51a1019e75b2e1e2813245555e`, as in the source | Four programs, a user-defined type with an array member, a module, tasks, the attribute `OpcUaAccess` |
| `gologix_program_v35.L5X`: program with context, version 35.00 | [danomagnum/gologix](https://github.com/danomagnum/gologix) v0.44.0-beta, `tests/gologix_tests_Program.L5X` | `4127f3221b0346b1a43bb393cb501768f203d96cf134d147010334322e44c9e5`, as in the source (from the Go module cache) | Hidden BOOL hosts, nested types, TIMER, COUNTER and CONTROL tags, string types of the user, arrays of structures, BOOL arrays, `Use="Context"` |
| `acd_controller_v34.L5X`: controller, version 34.01, 1756-L85E | [hutcheb/acd](https://github.com/hutcheb/acd) `5633418157e42c86e17e6ed562db98120f2ceb65`, `resources/ACDTestsWithAOI.L5X`, SHA-256 there `89265a5ff85bc7bc14f7e86b0ae6ae2028b354a98cce1cd187fdaa2a35792096` | `ceb2915ef29bb098ab3d8741ee0f897cdd91ccd3a526f138c6a9781787c30186`. **Changed on 2026-12-30:** the values of the attributes `CreatedBy` and `EditedBy` are replaced by `REMOVED`; nothing else | An alias of a member, tags that are Read Only, None and constant, in the controller and in a program; an Add-On Instruction |

Checked before they were committed: the licence of each source at the
revision named (a licence file for the whole repository, none that excludes
the export; hutcheb/acd has no NOTICE file), and the content for data of a
person or a plant. All three start with a byte order mark and have CRLF
line ends, which `.gitattributes` keeps; the file written here has neither.
