// SPDX-License-Identifier: MIT

package logixsnapshot

import (
	"errors"
	"time"

	"github.com/otfabric/go-ethernetip/logix"
)

// Format and Version are what a file says it is.
const (
	Format  = "otfabric-logix-snapshot"
	Version = 1
)

var (
	// ErrFormat reports a file that is not a snapshot, or not in the one
	// form that its version has.
	ErrFormat = errors.New("logixsnapshot: not a snapshot")
	// ErrVersion reports a snapshot of another version.
	ErrVersion = errors.New("logixsnapshot: unsupported version")
	// ErrLimit reports a snapshot above one of the limits: [MaxFile],
	// [MaxTags], [MaxTypes], [MaxMembers], [MaxValues].
	ErrLimit = errors.New("logixsnapshot: limit exceeded")
)

// The limits of a snapshot, for Take, Write and Parse alike.
const (
	// MaxFile is the size of a file in octets.
	MaxFile = 32 << 20
	MaxTags = 4096
	// MaxTypes and MaxMembers count the structures and the members of all of
	// them.
	MaxTypes   = 4096
	MaxMembers = 1 << 16
	// MaxValues counts single values, structures and arrays.
	MaxValues = 1 << 18
)

// maxNesting is how deep structures may contain each other.
const maxNesting = 32

// The lengths of names. A member has the 40 characters of a Logix name. That of
// a tag, with its members and indices, has to fit in the 255 words of a CIP
// path, which is shorter than maxName as text.
const (
	maxMember = 40
	maxName   = 1024
)

const (
	// numberBits is the size of a dimension and of a length, on every
	// platform: an int has more bits on some.
	numberBits = 31
	maxNumber  = 1<<numberBits - 1
	// maxCodes is above the number of codes that a comparison with a project
	// has.
	maxCodes = 256
)

// Snapshot is what a controller said of some tags, each at its own time.
type Snapshot struct {
	// Started and Finished are around all requests. The clock of this computer
	// is read once, for Started; the other times, those of the tags too, are
	// Started and what a steady clock measured since. So they are in order
	// even when the clock of the computer is set meanwhile. A file has them in
	// microseconds, and cuts off what is finer.
	Started, Finished time.Time
	// ChangesTold says that the controller tells whether its tags changed
	// (class 0xAC), and that they did not. When it is false the controller does
	// not tell, or only that it is locked.
	ChangesTold bool
	// Controller is the identity of the device, nil when it did not give one.
	Controller *Controller
	// Project is the project that the caller named, nil without one.
	Project *Project
	// Types are the structures that the tags are made of, sorted by name.
	Types []Type
	// Tags are sorted by name.
	Tags []Tag
}

// Controller is the identity that a device gives. It does not say which
// project it runs.
type Controller struct {
	Vendor, DeviceType, ProductCode uint16
	Major, Minor                    uint8
	Serial                          uint32
	// Name is the product name, written like a STRING ([Value]).
	Name string
}

// Project is a note about an L5X file.
type Project struct {
	// Fingerprint is that of [logixproject.Fingerprint] for the file, and not
	// something the controller said.
	Fingerprint string
	// Complete is false for the export of a part of a project.
	Complete bool
}

// Type is a structure: its members without the hidden ones.
type Type struct {
	Name    string
	Members []Member
}

// Member is a member of a [Type].
type Member struct {
	Name string
	// Type is an atomic type, STRING or the name of a [Type].
	Type string
	// Elements is the length of an array, 0 for a single value.
	Elements int
}

// Tag is a tag, or an element or member of one, with its value.
type Tag struct {
	// Name is the full name as the controller writes it, or as the caller did,
	// without spaces, when the controller does not list all of it.
	Name string
	// Type is an atomic type, STRING or the name of a [Type]; empty when it is
	// not known.
	Type string
	// Dims are the dimensions of an array, nil for a single value.
	Dims []int
	// Access is the external access of the tag as a whole.
	Access logix.ExternalAccess
	// From and To are the times before the first request for the value and after
	// the last answer: the value is from between them. They are not before
	// Started, not after Finished, and From is not after To.
	From, To time.Time
	// Project is the outcome of the comparison with the project, nil without
	// one.
	Project *TagProject
	Value   Value
}

// TagProject tells how the tag's declaration in the project compares with the
// controller ([logixproject.CompareController]).
type TagProject struct {
	// Outcome is "compatible", "incompatible" or "indeterminate", or
	// "excluded" or "not-declared" when there is nothing to compare with.
	Outcome string
	// Codes are those of the reasons, of the data types included, sorted.
	Codes []string
}

// Value is a value, whose form follows from its type. Exactly one of the
// fields counts.
type Value struct {
	// Text is a single value in the form of the file (docs/SNAPSHOT.md):
	// "true", "-12", "0.1", "NaN:7FC00000", or a STRING.
	Text string
	// Parts are the members of a structure in the order of its [Type], or the
	// elements of an array, the last index counting fastest.
	Parts []Value
	// Unreadable says why there is no value.
	Unreadable *Unreadable
}

// The reasons of [Unreadable].
const (
	// CodeRefused: the controller answered with an error, which is in Status.
	CodeRefused = "refused"
	// CodeNotListed: the controller does not list the tag. That is so for one
	// that does not exist and for one without external access.
	CodeNotListed = "not-listed"
	// CodeNoMember: the tag is there, and has no such member or element. A
	// STRING is one value here: it has none.
	CodeNoMember = "no-member"
	// CodeSystem: a tag of the controller itself, which is not to be accessed.
	CodeSystem = "system"
	// CodeType: a type that has no form in this version, or a definition that
	// contradicts itself: that of a structure, or a name that is listed twice.
	CodeType = "type"
	// CodeSize: more elements than one request can name, or a name that is too
	// long for one.
	CodeSize = "size"
	// CodeMismatch: the controller answered a value of another type or size than
	// it lists.
	CodeMismatch = "mismatch"
)

var unreadableCodes = []string{CodeRefused, CodeNotListed, CodeNoMember, CodeSystem, CodeType, CodeSize, CodeMismatch}

// Unreadable says why a value could not be read.
type Unreadable struct {
	// Code is one of the Code constants above.
	Code string
	// Status and Extended are the CIP status for [CodeRefused]. Extended is 0
	// when the answer had none.
	Status   uint8
	Extended uint16
}

// State sums up a [Tag].
type State string

// The states of a tag.
const (
	// StateRead: every value was read.
	StateRead State = "read"
	// StatePartial: some were, and some are Unreadable.
	StatePartial State = "partial"
	// StateUnreadable: none was.
	StateUnreadable State = "unreadable"
	// StateNotListed: the controller does not list the tag.
	StateNotListed State = "not-listed"
)

// State returns the state of the tag.
func (t *Tag) State() State {
	if u := t.Value.Unreadable; u != nil && u.Code == CodeNotListed {
		return StateNotListed
	}
	switch read, not := t.Value.count(); {
	case not == 0:
		return StateRead
	case read == 0:
		return StateUnreadable
	default:
		return StatePartial
	}
}

// count returns how many single values were read, and how many places were
// not.
func (v *Value) count() (read, not int) {
	switch {
	case v.Unreadable != nil:
		return 0, 1
	case v.Parts == nil:
		return 1, 0
	}
	for i := range v.Parts {
		r, n := v.Parts[i].count()
		read, not = read+r, not+n
	}
	return read, not
}

// Tag returns the tag of a name, without regard to case.
func (s *Snapshot) Tag(name string) (*Tag, bool) {
	for i := range s.Tags {
		if fold(s.Tags[i].Name) == fold(name) {
			return &s.Tags[i], true
		}
	}
	return nil, false
}

// typeMap returns the types by their name in lower case.
func (s *Snapshot) typeMap() map[string]*Type {
	m := make(map[string]*Type, len(s.Types))
	for i := range s.Types {
		m[fold(s.Types[i].Name)] = &s.Types[i]
	}
	return m
}
