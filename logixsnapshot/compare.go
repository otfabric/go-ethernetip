// SPDX-License-Identifier: MIT

package logixsnapshot

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/otfabric/go-ethernetip/logix"
)

// Schema is how the types of two snapshots compare: data type, dimensions,
// members, and the external access of the tag. It says nothing about values, and
// nothing about the access of a single member, which a controller does not tell.
type Schema uint8

// The outcomes for a type.
const (
	// SchemaIndeterminate: one of the two does not tell, or neither does.
	SchemaIndeterminate Schema = iota
	// SchemaCompatible: what both tell agrees.
	SchemaCompatible
	// SchemaIncompatible: a difference is certain.
	SchemaIncompatible
)

// String returns the outcome in lower case.
func (s Schema) String() string {
	return [...]string{"indeterminate", "compatible", "incompatible"}[min(s, SchemaIncompatible)]
}

// Values is how the values of two snapshots compare, where both have one of
// the same type. It says nothing about types.
type Values uint8

// The outcomes for values.
const (
	// ValuesIndeterminate: no difference was seen, and some values have nothing
	// to be compared with.
	ValuesIndeterminate Values = iota
	// ValuesEqual: every value is in both, with the same bits.
	ValuesEqual
	// ValuesChanged: at least one value differs.
	ValuesChanged
)

// String returns the outcome in lower case.
func (v Values) String() string {
	return [...]string{"indeterminate", "equal", "changed"}[min(v, ValuesChanged)]
}

// Relation is how a note of two snapshots compares. It changes no outcome.
type Relation uint8

// The relations.
const (
	// RelationUnknown: one of the two does not have it, or they cannot be
	// compared.
	RelationUnknown Relation = iota
	RelationSame
	RelationDifferent
)

// String returns the relation in lower case.
func (r Relation) String() string {
	return [...]string{"unknown", "same", "different"}[min(r, RelationDifferent)]
}

// Outcome sums up a tag, or a whole comparison.
type Outcome string

// The outcomes of a tag, the first that applies in this order. The outcome of a
// [Report] is [OutcomeDifferent], [OutcomeIndeterminate] or [OutcomeEqual].
const (
	// OutcomeMissing: the later snapshot says that the controller does not
	// list the tag, and the earlier one has it. OutcomeAdded is the reverse.
	OutcomeMissing Outcome = "missing"
	OutcomeAdded   Outcome = "added"
	// OutcomeIncompatible: the types differ. Values may differ as well.
	OutcomeIncompatible Outcome = "incompatible"
	// OutcomeChanged: the types do not differ, and a value does.
	OutcomeChanged Outcome = "changed"
	// OutcomeUnreadable: no difference was seen, and one of the two could not
	// read a value.
	OutcomeUnreadable Outcome = "unreadable"
	// OutcomeIndeterminate: no difference was seen, and the tag cannot be
	// compared, for example because only one of the two took it.
	OutcomeIndeterminate Outcome = "indeterminate"
	OutcomeEqual         Outcome = "equal"
	// OutcomeDifferent is for a [Report] only.
	OutcomeDifferent Outcome = "different"
)

// Codes of a [Difference].
const (
	// DiffValue: a value of the same type differs.
	DiffValue = "value"
	// DiffType: the data type of a tag, or of a member of a structure, by its
	// name or by what it is made of; DiffDimensions: the size of an array.
	DiffType       = "type"
	DiffDimensions = "dimensions"
	// DiffMember: a member that only one of the structures has.
	DiffMember = "member"
	// DiffAccess: the external access differs, or is not known in one or both.
	DiffAccess = "access"
	// DiffListed: the controller lists the tag in one and not in the other.
	DiffListed = "listed"
	// DiffSelected: only one of the snapshots took the tag.
	DiffSelected = "selected"
	// DiffUnreadable: a value could not be read in one or in both.
	DiffUnreadable = "unreadable"
)

// Difference is one thing that differs or cannot be compared.
type Difference struct {
	// Code is one of the Diff constants.
	Code string
	// Path is the full name of the value, tag or member of a type
	// ("Pump1.Limit.High", "Motor.Speed").
	Path string
	// Before and After are what the two have, empty where one has nothing:
	// values in the form of the file, types ("DINT[4]"), or why there is none
	// ("refused 0x0F").
	Before, After string
}

// TagReport is the result for one tag.
type TagReport struct {
	Name    string
	Outcome Outcome
	Schema  Schema
	Values  Values
	// Differences are in the order of the value.
	Differences []Difference
}

// TypeReport lists how two structures of one name differ.
type TypeReport struct {
	Name        string
	Differences []Difference
}

// Report is the result of [Compare].
type Report struct {
	// Outcome is OutcomeDifferent when a tag is missing, added, incompatible or
	// changed, OutcomeEqual when all are equal, and else OutcomeIndeterminate.
	Outcome Outcome
	// Schema and Values are the worst of the tags, each by itself: a certain
	// difference, then what is not certain.
	Schema Schema
	Values Values
	// Identity tells whether the devices gave the same vendor, type, product
	// code and serial number. Project tells whether the project files that were
	// named have the same fingerprint. Neither changes an outcome, and neither
	// shows what the controllers run.
	Identity, Project Relation
	// Types are the structures that both have and that differ, by name.
	Types []TypeReport
	// Tags are the tags of both, by name.
	Tags []TagReport
}

// Compare tells what differs between two snapshots, before and after. It
// compares what they say and asks no controller.
//
// Types and values are two questions, and so are the identity and the project:
// see [Report]. Two values are equal when they have the same bits: there is no
// tolerance, -0 is not 0, and a NaN equals one with the same bits. In a
// structure whose members differ, those that both have are compared, by name.
//
// The error is for a snapshot that a program put together and that
// [Snapshot.Write] refuses: nothing can be said of it. Those of [Take] and
// [Parse] are in order.
func Compare(before, after *Snapshot) (*Report, error) {
	for _, s := range []*Snapshot{before, after} {
		if s == nil {
			return nil, fmt.Errorf("%w: there is none", ErrFormat)
		}
		if err := s.valid(); err != nil {
			return nil, err
		}
	}
	return compare(before, after), nil
}

// compare compares two snapshots that are in order.
func compare(before, after *Snapshot) *Report {
	c := &comparison{a: before.typeMap(), b: after.typeMap(), same: map[string]bool{}, reports: map[string]*TypeReport{}, indices: map[*Type]map[string]int{}}
	r := &Report{Identity: identityRelation(before, after), Project: projectRelation(before.Project, after.Project)}
	in := map[string]*[2]*Tag{}
	var order []string
	for side, s := range []*Snapshot{before, after} {
		for i := range s.Tags {
			key := fold(s.Tags[i].Name)
			if in[key] == nil {
				in[key] = &[2]*Tag{}
				order = append(order, key)
			}
			in[key][side] = &s.Tags[i]
		}
	}
	slices.Sort(order)
	for _, key := range order {
		r.Tags = append(r.Tags, c.tag(in[key][0], in[key][1]))
	}
	for _, t := range c.reports {
		r.Types = append(r.Types, *t)
	}
	slices.SortFunc(r.Types, func(a, b TypeReport) int { return strings.Compare(fold(a.Name), fold(b.Name)) })
	r.total()
	return r
}

func (r *Report) total() {
	r.Outcome, r.Schema, r.Values = OutcomeEqual, SchemaCompatible, ValuesEqual
	for i := range r.Tags {
		t := &r.Tags[i]
		r.Schema, r.Values = worseSchema(r.Schema, t.Schema), worseValues(r.Values, t.Values)
		switch t.Outcome {
		case OutcomeEqual:
		case OutcomeUnreadable, OutcomeIndeterminate:
			if r.Outcome == OutcomeEqual {
				r.Outcome = OutcomeIndeterminate
			}
		default:
			r.Outcome = OutcomeDifferent
		}
	}
}

func worseSchema(a, b Schema) Schema {
	if a == SchemaIncompatible || b == SchemaIncompatible {
		return SchemaIncompatible
	}
	return min(a, b)
}

func worseValues(a, b Values) Values {
	if a == ValuesChanged || b == ValuesChanged {
		return ValuesChanged
	}
	return min(a, b)
}

func identityRelation(a, b *Snapshot) Relation {
	x, y := a.Controller, b.Controller
	switch {
	case x == nil || y == nil:
		return RelationUnknown
	case x.Vendor == y.Vendor && x.DeviceType == y.DeviceType && x.ProductCode == y.ProductCode && x.Serial == y.Serial:
		return RelationSame
	default:
		return RelationDifferent
	}
}

func projectRelation(a, b *Project) Relation {
	if a == nil || b == nil {
		return RelationUnknown
	}
	// Fingerprints of different versions cannot be compared.
	va, _, oka := strings.Cut(a.Fingerprint, ":")
	vb, _, okb := strings.Cut(b.Fingerprint, ":")
	switch {
	case !oka || !okb || va != vb:
		return RelationUnknown
	case a.Fingerprint == b.Fingerprint:
		return RelationSame
	default:
		return RelationDifferent
	}
}

type comparison struct {
	a, b    map[string]*Type
	same    map[string]bool
	reports map[string]*TypeReport
	indices map[*Type]map[string]int
}

// index is byName, made once for each type: there can be many values of one.
func (c *comparison) index(t *Type) map[string]int {
	if c.indices[t] == nil {
		c.indices[t] = byName(t)
	}
	return c.indices[t]
}

func (c *comparison) tag(a, b *Tag) TagReport {
	if a == nil || b == nil {
		r := TagReport{Outcome: OutcomeIndeterminate}
		d := Difference{Code: DiffSelected}
		if a != nil {
			r.Name, d.Before = a.Name, string(a.State())
		} else {
			r.Name, d.After = b.Name, string(b.State())
		}
		d.Path = r.Name
		r.Differences = []Difference{d}
		return r
	}
	r := &TagReport{Name: b.Name}
	add := func(code, before, after string) {
		r.Differences = append(r.Differences, Difference{Code: code, Path: r.Name, Before: before, After: after})
	}
	sa, sb := a.State(), b.State()
	switch {
	case sa == StateNotListed && sb == StateNotListed:
		r.Outcome = OutcomeIndeterminate
		add(DiffListed, string(sa), string(sb))
		return *r
	case sa == StateNotListed && !b.listed() || sb == StateNotListed && !a.listed():
		// One was not listed, and the other could not be looked at.
		r.Outcome = OutcomeIndeterminate
		add(DiffListed, a.Value.summary(), b.Value.summary())
		return *r
	case sa == StateNotListed || sb == StateNotListed:
		r.Outcome, r.Schema = OutcomeMissing, SchemaIncompatible
		if sa == StateNotListed {
			r.Name, r.Outcome = b.Name, OutcomeAdded
		} else {
			r.Name = a.Name
		}
		add(DiffListed, string(sa), string(sb))
		return *r
	}
	r.Schema, r.Values = SchemaCompatible, ValuesEqual
	same := a.Type != "" && b.Type != "" && c.sameType(a.Type, b.Type) // which reports a structure that differs
	switch {
	case a.Type != "" && b.noMember() || a.noMember() && b.Type != "":
		r.Schema = SchemaIncompatible // a member or an element that is gone, or new
	case a.Type == "" || b.Type == "":
		r.Schema = SchemaIndeterminate
	case !slices.Equal(a.Dims, b.Dims):
		r.Schema = SchemaIncompatible
		add(DiffDimensions, a.typeText(), b.typeText())
	case !same:
		r.Schema = SchemaIncompatible
		add(DiffType, a.typeText(), b.typeText())
	}
	switch {
	case a.Access == logix.AccessUnknown || b.Access == logix.AccessUnknown:
		// Not known in both is not the same in both.
		r.Schema = worseSchema(r.Schema, SchemaIndeterminate)
		add(DiffAccess, a.Access.String(), b.Access.String())
	case a.Access != b.Access:
		r.Schema = SchemaIncompatible
		add(DiffAccess, a.Access.String(), b.Access.String())
	}
	unreadable := c.values(r, place{&where{name: r.Name}, a.Type, a.Dims, &a.Value}, place{&where{name: r.Name}, b.Type, b.Dims, &b.Value})
	switch {
	case r.Schema == SchemaIncompatible:
		r.Outcome = OutcomeIncompatible
	case r.Values == ValuesChanged:
		r.Outcome = OutcomeChanged
	case unreadable:
		r.Outcome = OutcomeUnreadable
	case r.Schema == SchemaIndeterminate || r.Values == ValuesIndeterminate:
		r.Outcome = OutcomeIndeterminate
	default:
		r.Outcome = OutcomeEqual
	}
	return *r
}

// listed reports whether the controller was seen to list the tag.
func (t *Tag) listed() bool {
	u := t.Value.Unreadable
	return u == nil || t.Type != "" || t.Access != logix.AccessUnknown || u.Code != CodeRefused && u.Code != CodeNotListed
}

func (t *Tag) noMember() bool {
	return t.Value.Unreadable != nil && t.Value.Unreadable.Code == CodeNoMember
}

func (t *Tag) typeText() string {
	if t.Dims == nil {
		return t.Type
	}
	return t.Type + strings.ReplaceAll(fmt.Sprint(t.Dims), " ", ",")
}

func (m *Member) typeText() string {
	if m.Elements == 0 {
		return m.Type
	}
	return m.Type + "[" + strconv.Itoa(m.Elements) + "]"
}

// sameType compares two types by name and by members, each pair once. What
// differs in a structure goes into its report. The order of the members is not
// compared: it says where they are, not what they are.
func (c *comparison) sameType(a, b string) bool {
	if fold(a) != fold(b) {
		return false
	}
	if single(a) || single(b) {
		return a == b
	}
	key := fold(a)
	if same, ok := c.same[key]; ok {
		return same
	}
	ta, tb := c.a[key], c.b[key]
	r := &TypeReport{Name: tb.Name}
	add := func(code, member, before, after string) {
		r.Differences = append(r.Differences, Difference{Code: code, Path: tb.Name + "." + member, Before: before, After: after})
	}
	mb := byName(tb)
	for i := range ta.Members {
		m := &ta.Members[i]
		j, ok := mb[fold(m.Name)]
		if !ok {
			add(DiffMember, m.Name, m.typeText(), "")
			continue
		}
		n := &tb.Members[j]
		same := c.sameType(m.Type, n.Type)
		switch {
		case m.Elements != n.Elements:
			add(DiffDimensions, n.Name, m.typeText(), n.typeText())
		case !same:
			add(DiffType, n.Name, m.typeText(), n.typeText())
		}
	}
	ma := byName(ta)
	for i := range tb.Members {
		if _, ok := ma[fold(tb.Members[i].Name)]; !ok {
			add(DiffMember, tb.Members[i].Name, "", tb.Members[i].typeText())
		}
	}
	c.same[key] = len(r.Differences) == 0
	if !c.same[key] {
		c.reports[key] = r
	}
	return c.same[key]
}

func byName(t *Type) map[string]int {
	m := make(map[string]int, len(t.Members))
	for i := range t.Members {
		m[fold(t.Members[i].Name)] = i
	}
	return m
}

// place is a value with its type and name.
type place struct {
	at   *where
	typ  string
	dims []int
	v    *Value
}

// values compares two values, and reports whether one of them has a part that
// could not be read.
func (c *comparison) values(r *TagReport, a, b place) (unreadable bool) {
	if a.v.Unreadable != nil || b.v.Unreadable != nil {
		r.Values = worseValues(r.Values, ValuesIndeterminate)
		r.Differences = append(r.Differences, Difference{Code: DiffUnreadable, Path: b.at.String(), Before: a.v.summary(), After: b.v.summary()})
		return true
	}
	ta, tb := c.a[fold(a.typ)], c.b[fold(b.typ)]
	switch {
	case !slices.Equal(a.dims, b.dims) || fold(a.typ) != fold(b.typ):
		r.Values = worseValues(r.Values, ValuesIndeterminate)
		return false
	case b.dims != nil:
		for i := range b.v.Parts {
			at := &where{up: b.at, i: i, dims: b.dims}
			unreadable = c.values(r, place{at, a.typ, nil, &a.v.Parts[i]}, place{at, b.typ, nil, &b.v.Parts[i]}) || unreadable
		}
		return unreadable
	case ta == nil || tb == nil:
		if a.v.Text != b.v.Text {
			r.Values = ValuesChanged
			r.Differences = append(r.Differences, Difference{Code: DiffValue, Path: b.at.String(), Before: a.v.Text, After: b.v.Text})
		}
		return false
	}
	ma := c.index(ta)
	both := 0
	for i := range tb.Members {
		m := &tb.Members[i]
		j, ok := ma[fold(m.Name)]
		if !ok {
			continue
		}
		both++
		at := &where{up: b.at, name: m.Name}
		unreadable = c.values(r, place{at, ta.Members[j].Type, ta.Members[j].dims(), &a.v.Parts[j]}, place{at, m.Type, m.dims(), &b.v.Parts[i]}) || unreadable
	}
	if both < len(ta.Members) || both < len(tb.Members) {
		r.Values = worseValues(r.Values, ValuesIndeterminate)
	}
	return unreadable
}

func (m *Member) dims() []int {
	if m.Elements == 0 {
		return nil
	}
	return []int{m.Elements}
}

// summary is a value in a [Difference] about one that cannot be read.
func (v *Value) summary() string {
	switch u := v.Unreadable; {
	case u == nil && v.Parts != nil:
		return "read"
	case u == nil:
		return v.Text
	case u.Extended != 0:
		return fmt.Sprintf("%s 0x%02X/0x%04X", u.Code, u.Status, u.Extended)
	case u.Status != 0:
		return fmt.Sprintf("%s 0x%02X", u.Code, u.Status)
	default:
		return u.Code
	}
}
