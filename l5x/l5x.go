// SPDX-License-Identifier: MIT

// Package l5x reads the L5X files that Studio 5000 Logix Designer exports: a
// controller project, or a part of one, as declarations.
//
// [Parse] returns a [Project] with the data types, the tags of the controller
// and of each program, their external access and the values the export
// carries. It reads and never writes L5X, does no I/O beyond the reader it is
// given, and depends on no other package of this module: comparing a project
// with a controller, or generating code from it, is the work of packages above
// this one and above package logix.
//
// What a file does not say stays unknown. A declaration has no offset, no
// size and no structure handle, because an L5X file has none. An external
// access that is absent is [AccessUnknown], never Read/Write. A value that is
// absent, or in a form that is not read, has a [State] that says so and is
// never a zero. What was left out is listed: [Project.Problems],
// [Project.Excluded], [Project.Skipped].
//
// A value is that of the project when it was exported. It is no measurement,
// and no statement about a controller.
//
// The format is described by Rockwell Automation publication 1756-RM014. The
// elements read here are those seen in exports of Studio 5000
// (testdata/l5x/README.md); docs/L5X-MAPPING.md says how each relates to what
// a controller tells a client.
package l5x

import "strings"

// Project is the content of an L5X file. It is not changed after [Parse] and
// is safe for concurrent use; treat its slices as read-only.
type Project struct {
	Source Source

	// SchemaRevision is that of the format, SoftwareRevision that of the
	// Studio 5000 that wrote the file, both as written.
	SchemaRevision   string
	SoftwareRevision string
	// TargetType and TargetName say what was exported ("Controller",
	// "Program", "DataType", ...).
	TargetType string
	TargetName string
	// ContainsContext says whether the file has components that are there
	// only because the target refers to them ([UseContext]). It is Unknown
	// when the file does not say it as "true" or "false".
	ContainsContext Flag

	Controller Controller
	Types      []DataType
	// Tags are the tags of the controller scope.
	Tags     []Tag
	Programs []Program
	// Instructions are the Add-On Instructions and Modules the I/O modules,
	// by name: their content is not read.
	Instructions []Component
	Modules      []Component

	// Excluded lists the tags and programs that were left out on purpose.
	Excluded []Exclusion
	// Skipped counts the elements that were not read, by their XML name.
	Skipped []Skipped
	// Problems lists what the project does not tell or tells in a way that
	// is not understood, in the order of the file.
	Problems []Problem

	types        map[string]*DataType
	tags         map[string]*Tag
	programs     map[string]*Program
	instructions map[string]bool
	excluded     map[string]string
	limits       Limits
	context      bool // a part is there as context, or may be
}

// Source says which file a project was read from.
type Source struct {
	// SHA256 is the digest of the file, in lower-case hexadecimal.
	SHA256 string
	// Size is its size in octets.
	Size int64
}

// Complete reports whether the file says that it is the export of a whole
// controller: its target is the controller, and nothing in it is there as
// context. Any other file, one that does not say so included, is taken for a
// part of a project: that it does not declare a name does not mean that the
// project does not.
//
// A complete project can still have parts that were left out: they are in
// Excluded and Skipped.
func (p *Project) Complete() bool {
	return p.TargetType == "Controller" && p.ContainsContext == No && p.Controller.Use == UseTarget && !p.context
}

// Use is the role of a component in an export.
type Use uint8

// Roles.
const (
	// UseUnspecified: the file does not say.
	UseUnspecified Use = iota
	// UseTarget: the component was exported, or belongs to one that was.
	UseTarget
	// UseContext: the component is there for reference only.
	UseContext
)

// String returns the name of the role.
func (u Use) String() string {
	switch u {
	case UseTarget:
		return "target"
	case UseContext:
		return "context"
	default:
		return "unspecified"
	}
}

// Controller is what the file says about the controller.
type Controller struct {
	Name string
	// Processor is the catalog number, empty in an export of a part.
	Processor string
	// Revision is the firmware revision ("35.11"), empty in an export of a
	// part.
	Revision    string
	Description string
	Use         Use
	Line        int
}

// Component is a part of the project of which only the name is read.
type Component struct {
	Name string
	Use  Use
	// Encoded says that the content is source protected.
	Encoded bool
	Line    int
}

// DataType is a user-defined data type.
type DataType struct {
	Name        string
	Description string
	// Family is "StringFamily" for a string type, else "NoFamily".
	Family  string
	Class   string
	Use     Use
	Members []Member
	Line    int

	members map[string]int
	whole   Access
	height  int
}

// IsString reports whether the type is a string type of the user.
func (t *DataType) IsString() bool { return t.Family == "StringFamily" }

// Recognized reports whether the class and the family are known: a type of the
// user that is a structure or a string type. What another class or family
// means for a client is not known, and neither is it when the file does not
// give them. The external access of all that is in such a type is therefore
// unknown ([Project.Lookup]).
func (t *DataType) Recognized() bool {
	return t.Class == "User" && (t.Family == "NoFamily" || t.Family == "StringFamily")
}

// Member returns the member called name, without regard to case.
func (t *DataType) Member(name string) (*Member, bool) {
	i, ok := t.members[fold(name)]
	if !ok {
		return nil, false
	}
	return &t.Members[i], true
}

// Member is a member of a data type, in the order of the file. The order is
// that of the declaration: it is no layout.
type Member struct {
	Name        string
	Description string
	// Type is the data type, "BIT" for a bit of a hidden member.
	Type string
	// Dimension is the number of elements of an array, 0 for a single value.
	Dimension int
	Radix     string
	// Hidden marks a member that Studio 5000 made to hold BIT members.
	Hidden bool
	// Host is the hidden member that holds a BIT member, and Bit its number
	// in it. Host is empty for every other member.
	Host   string
	Bit    int
	Access Access
	Line   int
}

func (m *Member) dims() []int {
	if m.Dimension == 0 {
		return nil
	}
	return []int{m.Dimension}
}

// Program is a program with its tags.
type Program struct {
	Name        string
	Description string
	Use         Use
	Tags        []Tag
	Line        int

	tags map[string]*Tag
}

// Usage is how a tag of a program is used, as written. A program parameter
// can be reached from outside the program in ways a local tag cannot, so the
// difference is kept. No access is derived from it, but that of an InOut
// parameter is taken away: it is passed by reference and has no external
// access of its own (1756-RM094), so [Project.Lookup] gives it as unknown.
type Usage string

// Usages. An export does not write one for a local tag of a program or a tag
// of the controller.
const (
	UsageNone   Usage = ""
	UsageLocal  Usage = "Local"
	UsageInput  Usage = "Input"
	UsageOutput Usage = "Output"
	UsageInOut  Usage = "InOut"
	UsagePublic Usage = "Public"
)

// TagKind is what a tag is.
type TagKind uint8

// Kinds of tags.
const (
	// TagBase is a tag with storage of its own.
	TagBase TagKind = iota
	// TagAlias is another name for the storage of a tag or a part of one.
	TagAlias
	// TagProduced and TagConsumed have storage and are exchanged between
	// controllers; what they are connected with is not read.
	TagProduced
	TagConsumed
)

// String returns the name Studio 5000 uses.
func (k TagKind) String() string {
	switch k {
	case TagBase:
		return "Base"
	case TagAlias:
		return "Alias"
	case TagProduced:
		return "Produced"
	case TagConsumed:
		return "Consumed"
	default:
		return "unknown"
	}
}

// Tag is a declaration of a tag.
type Tag struct {
	Name        string
	Description string
	Kind        TagKind
	// Type is the data type; empty for an alias, whose type is that of its
	// target.
	Type string
	// Dims are the dimensions, nil for a single value.
	Dims  []int
	Radix string
	Usage Usage
	// Access is the external access the file gives for this name. For an
	// alias, what may be done is in Target.
	Access Access
	// Constant is unknown when the file does not say, as for an alias.
	Constant Flag
	// AliasFor is the target of an alias as written, and Target what it
	// stands for, nil when the file does not describe that
	// ([ProblemAlias]).
	AliasFor string
	Target   *Reference
	// Value is the value in the export.
	Value Value
	Use   Use
	Line  int
}

// Flag is a yes or no that a file can leave out.
type Flag uint8

// Flags.
const (
	Unknown Flag = iota
	No
	Yes
)

// String returns "yes", "no" or "unknown".
func (f Flag) String() string {
	switch f {
	case No:
		return "no"
	case Yes:
		return "yes"
	default:
		return "unknown"
	}
}

// Access is the external access of a tag or a member: what a client outside
// the controller may do.
type Access uint8

// Kinds of access.
const (
	// AccessUnknown: the file does not say, or says something without a
	// known meaning. It permits nothing.
	AccessUnknown Access = iota
	AccessReadWrite
	AccessReadOnly
	AccessNone
)

// String returns the name Studio 5000 uses.
func (a Access) String() string {
	switch a {
	case AccessReadWrite:
		return "Read/Write"
	case AccessReadOnly:
		return "Read Only"
	case AccessNone:
		return "None"
	default:
		return "unknown"
	}
}

// least returns what is left of a and b together: None when one of them is
// None, else unknown when one is unknown, else the narrower one.
func least(a, b Access) Access {
	switch {
	case a == AccessNone || b == AccessNone:
		return AccessNone
	case a == AccessUnknown || b == AccessUnknown:
		return AccessUnknown
	default:
		return max(a, b)
	}
}

// Codes of an [Exclusion].
const (
	// ExcludedSafety: a safety tag or program.
	ExcludedSafety = "safety"
	// ExcludedClass: the class of a tag or program has no known meaning, so
	// it is not known not to be a safety part.
	ExcludedClass = "class-unknown"
	// ExcludedTagType: the kind of a tag has no known meaning.
	ExcludedTagType = "tag-type-unknown"
)

// Exclusion is a tag or program that was left out on purpose.
type Exclusion struct {
	// Name is the full name, "Program:Main.Speed" for a tag of a program and
	// "Program:Main" for a program.
	Name string
	// Code is one of the Excluded constants, and Reason says it in words;
	// [ExclusionCodes] has them all.
	Code   string
	Reason string
	Line   int
}

// Skipped counts the elements of one name that were not read.
type Skipped struct {
	Element string
	Count   int
}

// Severity says how much a [Problem] matters.
type Severity uint8

// Severities.
const (
	// Info: the file does not say, or this package does not read it.
	Info Severity = iota
	// Warning: the file says something that does not fit together or has no
	// known meaning.
	Warning
)

// String returns "info" or "warning".
func (s Severity) String() string {
	if s == Warning {
		return "warning"
	}
	return "info"
}

// Codes of a [Problem].
const (
	// ProblemRevision: no export of this software revision is among the
	// tests of the package.
	ProblemRevision = "untested-revision"
	// ProblemContext: the file does not say whether it has components that
	// are there as context only, or contradicts itself about it, so it is
	// not taken for a whole project.
	ProblemContext = "context-unknown"
	// ProblemAccess: the external access is absent or has no known meaning.
	ProblemAccess = "access-unknown"
	// ProblemConstant: the attribute Constant is neither true nor false.
	ProblemConstant = "constant-unknown"
	// ProblemUsage: the usage of a tag has no known meaning, or the tag is
	// an InOut parameter, which stands for a tag that is not read.
	ProblemUsage = "usage-unknown"
	// ProblemClass: the class or the family of a data type is absent or has
	// no known meaning ([DataType.Recognized]).
	ProblemClass = "class-unknown"
	// ProblemType: a data type is named and not described. That is so for
	// predefined, Add-On-Defined and module-defined types, and in a part of
	// a project.
	ProblemType = "type-not-described"
	// ProblemAlias: the target of an alias is not described.
	ProblemAlias = "alias-unresolved"
	// ProblemValue: a value is there and was not understood, or only in
	// part.
	ProblemValue = "value-not-understood"
)

// ProblemCode is a code of a [Problem] with what it means for the project.
type ProblemCode struct {
	Code string
	// Unresolved: a declaration is left open by such a problem. The others
	// are notes, which leave every declaration as it is.
	Unresolved bool
}

// ProblemCodes returns all codes of a [Problem], sorted.
func ProblemCodes() []ProblemCode {
	return []ProblemCode{
		{ProblemAccess, true},
		{ProblemAlias, true},
		{ProblemClass, true},
		{ProblemConstant, true},
		{ProblemContext, true},
		{ProblemType, true},
		{ProblemRevision, false},
		{ProblemUsage, true},
		{ProblemValue, false},
	}
}

// ExclusionCodes returns all codes of an [Exclusion], sorted.
func ExclusionCodes() []string {
	return []string{ExcludedClass, ExcludedSafety, ExcludedTagType}
}

// Problem is something the project does not tell, or tells in a way that is
// not understood.
type Problem struct {
	Severity Severity
	// Code is one of the Problem constants; [ProblemCodes] has them all.
	Code string
	// Type is the data type that is not described, for [ProblemType]. A type
	// is listed once, where the file names it first.
	Type string
	// Where is the full name of the tag, type or member it is about.
	Where string
	Msg   string
	Line  int
}

// Unresolved reports whether the problem leaves a declaration open
// ([ProblemCode]). A code that is not known does.
func (p *Problem) Unresolved() bool {
	for _, c := range ProblemCodes() {
		if c.Code == p.Code {
			return c.Unresolved
		}
	}
	return true
}

// Type returns the user-defined data type called name, without regard to
// case.
func (p *Project) Type(name string) (*DataType, bool) {
	t, ok := p.types[fold(name)]
	return t, ok
}

// Program returns the program called name, without regard to case.
func (p *Project) Program(name string) (*Program, bool) {
	pr, ok := p.programs[fold(name)]
	return pr, ok
}

// Tag returns the tag called name of a program, or of the controller when
// program is empty, without regard to case. It does not look in the
// controller scope for a program; [Project.Lookup] does.
func (p *Project) Tag(program, name string) (*Tag, bool) {
	tags := p.tags
	if program != "" {
		pr, ok := p.programs[fold(program)]
		if !ok {
			return nil, false
		}
		tags = pr.tags
	}
	t, ok := tags[fold(name)]
	return t, ok
}

// TypeKind says what the file knows about a data type.
type TypeKind uint8

// Kinds of data types.
const (
	// TypeUnknown: the file names the type and does not describe it. In an
	// export of a whole controller that is a predefined type such as TIMER.
	TypeUnknown TypeKind = iota
	// TypeAtomic: a type with a single value, BOOL to LREAL and the types
	// for dates and times.
	TypeAtomic
	// TypeString: the predefined STRING, or a string type of the user.
	TypeString
	// TypeUser: a user-defined structure ([Project.Type]).
	TypeUser
	// TypeInstruction: the data of an Add-On Instruction.
	TypeInstruction
	// TypeModule: a type defined by a module; it has a colon in its name.
	TypeModule
)

// TypeKind classifies the data type called name.
func (p *Project) TypeKind(name string) TypeKind {
	if _, ok := atomics[strings.ToUpper(name)]; ok {
		return TypeAtomic
	}
	if t, ok := p.Type(name); ok {
		if t.IsString() {
			return TypeString
		}
		return TypeUser
	}
	switch {
	case strings.EqualFold(name, "STRING"):
		return TypeString
	case p.instructions[fold(name)]:
		return TypeInstruction
	case strings.Contains(name, ":"):
		return TypeModule
	default:
		return TypeUnknown
	}
}

// fold makes names comparable: Logix names are ASCII and ignore case.
func fold(s string) string { return strings.ToLower(s) }

// scoped returns the full name of a tag as a client of the controller writes
// it.
func scoped(program, tag string) string {
	switch {
	case program == "":
		return tag
	case tag == "":
		return "Program:" + program
	default:
		return "Program:" + program + "." + tag
	}
}
