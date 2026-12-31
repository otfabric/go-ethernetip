// SPDX-License-Identifier: MIT

package logixsnapshot

import (
	"errors"
	"reflect"
	"slices"
	"testing"

	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/logix"
)

// v builds a value: a text, a list of parts, or a reason.
func v(x ...any) Value {
	if len(x) == 1 {
		switch x := x[0].(type) {
		case string:
			return Value{Text: x}
		case *Unreadable:
			return Value{Unreadable: x}
		}
	}
	p := Value{Parts: []Value{}}
	for _, e := range x {
		if done, ok := e.(Value); ok {
			p.Parts = append(p.Parts, done)
		} else {
			p.Parts = append(p.Parts, v(e))
		}
	}
	return p
}

func tag(name, typ string, val Value, dims ...int) Tag {
	return Tag{Name: name, Type: typ, Dims: dims, Access: logix.AccessReadWrite, Value: val}
}

func snap(types []Type, tags ...Tag) *Snapshot { return &Snapshot{Types: types, Tags: tags} }

var (
	motor  = Type{"Motor", []Member{{"Speed", "DINT", 0}, {"Hours", "INT", 2}}}
	motor2 = Type{"motor", []Member{{"hours", "INT", 2}, {"SPEED", "DINT", 0}}} // the same in another order
	motor3 = Type{"Motor", []Member{{"Speed", "REAL", 0}, {"Hours", "INT", 3}, {"New", "BOOL", 0}}}
	line   = Type{"Line", []Member{{"M", "Motor", 0}, {"Name", "STRING", 0}}}
)

func TestCompare(t *testing.T) {
	refused := &Unreadable{Code: CodeRefused, Status: 0x0F}
	gone := tag("T", "", v(&Unreadable{Code: CodeNotListed}))
	gone.Access = logix.AccessUnknown
	noType := tag("T", "", v(&Unreadable{Code: CodeType}))
	locked := tag("T", "DINT", v("1"))
	locked.Access = logix.AccessReadOnly
	untold := tag("T", "DINT", v("1"))
	untold.Access = logix.AccessUnknown
	m := []Type{motor}
	one := v("5", v("1", "2"))
	for name, tc := range map[string]struct {
		a, b    *Snapshot
		outcome Outcome
		schema  Schema
		values  Values
		diffs   []string
	}{
		"equal":           {snap(nil, tag("T", "DINT", v("1"))), snap(nil, tag("t", "DINT", v("1"))), OutcomeEqual, SchemaCompatible, ValuesEqual, nil},
		"changed":         {snap(nil, tag("T", "DINT", v("1"))), snap(nil, tag("T", "DINT", v("2"))), OutcomeChanged, SchemaCompatible, ValuesChanged, []string{"value T 1 > 2"}},
		"zeros":           {snap(nil, tag("T", "REAL", v("0"))), snap(nil, tag("T", "REAL", v("-0"))), OutcomeChanged, SchemaCompatible, ValuesChanged, []string{"value T 0 > -0"}},
		"NaN":             {snap(nil, tag("T", "REAL", v("NaN:7FC00000"))), snap(nil, tag("T", "REAL", v("NaN:7FC00000"))), OutcomeEqual, SchemaCompatible, ValuesEqual, nil},
		"type":            {snap(nil, tag("T", "DINT", v("1"))), snap(nil, tag("T", "INT", v("1"))), OutcomeIncompatible, SchemaIncompatible, ValuesIndeterminate, []string{"type T DINT > INT"}},
		"dimensions":      {snap(nil, tag("T", "INT", v("1", "2"), 2)), snap(nil, tag("T", "INT", v("1", "2"), 1, 2)), OutcomeIncompatible, SchemaIncompatible, ValuesIndeterminate, []string{"dimensions T INT[2] > INT[1,2]"}},
		"array":           {snap(nil, tag("T", "INT", v("1", "2", "3", "4"), 2, 2)), snap(nil, tag("T", "INT", v("1", "2", "3", "5"), 2, 2)), OutcomeChanged, SchemaCompatible, ValuesChanged, []string{"value T[1,1] 4 > 5"}},
		"access":          {snap(nil, tag("T", "DINT", v("1"))), snap(nil, locked), OutcomeIncompatible, SchemaIncompatible, ValuesEqual, []string{"access T Read/Write > Read Only"}},
		"access not told": {snap(nil, tag("T", "DINT", v("1"))), snap(nil, untold), OutcomeIndeterminate, SchemaIndeterminate, ValuesEqual, []string{"access T Read/Write > unknown"}},
		"access never":    {snap(nil, untold), snap(nil, untold), OutcomeIndeterminate, SchemaIndeterminate, ValuesEqual, []string{"access T unknown > unknown"}},
		"missing":         {snap(nil, tag("T", "DINT", v("1"))), snap(nil, gone), OutcomeMissing, SchemaIncompatible, ValuesIndeterminate, []string{"listed T read > not-listed"}},
		"added":           {snap(nil, gone), snap(nil, tag("T", "DINT", v("1"))), OutcomeAdded, SchemaIncompatible, ValuesIndeterminate, []string{"listed T not-listed > read"}},
		"never there":     {snap(nil, gone), snap(nil, gone), OutcomeIndeterminate, SchemaIndeterminate, ValuesIndeterminate, []string{"listed T not-listed > not-listed"}},
		"unreadable":      {snap(nil, tag("T", "DINT", v("1"))), snap(nil, tag("T", "DINT", v(refused))), OutcomeUnreadable, SchemaCompatible, ValuesIndeterminate, []string{"unreadable T 1 > refused 0x0F"}},
		"both unreadable": {snap(nil, tag("T", "DINT", v(refused))), snap(nil, tag("T", "DINT", v(refused))), OutcomeUnreadable, SchemaCompatible, ValuesIndeterminate, []string{"unreadable T refused 0x0F > refused 0x0F"}},
		"no type":         {snap(nil, tag("T", "DINT", v("1"))), snap(nil, noType), OutcomeUnreadable, SchemaIndeterminate, ValuesIndeterminate, []string{"unreadable T 1 > type"}},
		"structure":       {snap(m, tag("T", "Motor", one)), snap([]Type{motor2}, tag("T", "motor", v(v("1", "3"), "5"))), OutcomeChanged, SchemaCompatible, ValuesChanged, []string{"value T.hours[1] 2 > 3"}},
		"partial":         {snap(m, tag("T", "Motor", v(refused, v("1", "2")))), snap(m, tag("T", "Motor", v("5", v("1", "3")))), OutcomeChanged, SchemaCompatible, ValuesChanged, []string{"unreadable T.Speed refused 0x0F > 5", "value T.Hours[1] 2 > 3"}},
		"not all of it":   {snap(m, tag("T", "Motor", v(refused, v("1", "2")))), snap(m, tag("T", "Motor", one)), OutcomeUnreadable, SchemaCompatible, ValuesIndeterminate, []string{"unreadable T.Speed refused 0x0F > 5"}},
		"members": {snap([]Type{line, motor}, tag("T", "Line", v(one, "a"))), snap([]Type{line, motor3}, tag("T", "Line", v(v("5", v("1", "2", "3"), "true"), "b"))),
			OutcomeIncompatible, SchemaIncompatible, ValuesChanged, []string{"type T Line > Line", "value T.Name a > b"}},
	} {
		r := compared(t, tc.a, tc.b)
		got := r.Tags[0]
		if len(r.Tags) != 1 || got.Outcome != tc.outcome || got.Schema != tc.schema || got.Values != tc.values || r.Schema != tc.schema || r.Values != tc.values {
			t.Errorf("%s: %+v, want %s, %s, %s", name, r, tc.outcome, tc.schema, tc.values)
		}
		wantDiffs(t, &got, tc.diffs...)
		want, ok := map[Outcome]Outcome{OutcomeEqual: OutcomeEqual, OutcomeUnreadable: OutcomeIndeterminate, OutcomeIndeterminate: OutcomeIndeterminate}[tc.outcome]
		if !ok {
			want = OutcomeDifferent
		}
		if r.Outcome != want {
			t.Errorf("%s: as a whole %s, want %s", name, r.Outcome, want)
		}
	}
}

// How a structure differs is said once, whatever the number of its values.
func TestCompareTypes(t *testing.T) {
	a := snap([]Type{line, motor}, tag("A", "Line", v(v("5", v("1", "2")), "a")), tag("B", "Motor", v("5", v("1", "2"))))
	b := snap([]Type{line, motor3}, tag("A", "Line", v(v("5", v("1", "2", "3"), "true"), "a")), tag("B", "Motor", v("5", v("1", "2", "3"), "true")))
	r := compared(t, a, b)
	want := []TypeReport{
		{"Line", []Difference{{DiffType, "Line.M", "Motor", "Motor"}}},
		{"Motor", []Difference{{DiffType, "Motor.Speed", "DINT", "REAL"}, {DiffDimensions, "Motor.Hours", "INT[2]", "INT[3]"}, {DiffMember, "Motor.New", "", "BOOL"}}},
	}
	if !reflect.DeepEqual(r.Types, want) {
		t.Errorf("%+v", r.Types)
	}
	back := compared(t, b, a)
	if d := back.Types[1].Differences[2]; d != (Difference{DiffMember, "Motor.New", "BOOL", ""}) {
		t.Errorf("%+v", d)
	}
}

// Only one of the two took a tag: that shows nothing about the controller.
func TestCompareSelection(t *testing.T) {
	r := compared(t, snap(nil, tag("A", "DINT", v("1")), tag("B", "DINT", v("1"))), snap(nil, tag("B", "DINT", v("1")), tag("C", "DINT", v("1"))))
	if r.Outcome != OutcomeIndeterminate || len(r.Tags) != 3 || r.Tags[0].Outcome != OutcomeIndeterminate || r.Tags[1].Outcome != OutcomeEqual || r.Tags[2].Outcome != OutcomeIndeterminate {
		t.Errorf("%+v", r)
	}
	wantDiffs(t, &r.Tags[0], "selected A read > ")
	wantDiffs(t, &r.Tags[2], "selected C  > read")
}

// The identity and the project are told, and decide nothing.
func TestCompareNotes(t *testing.T) {
	id := func(serial uint32, major uint8) *Controller {
		return &Controller{Vendor: 1, Major: major, Serial: serial}
	}
	for name, tc := range map[string]struct {
		a, b              Snapshot
		identity, project Relation
	}{
		"nothing":       {Snapshot{}, Snapshot{}, RelationUnknown, RelationUnknown},
		"one":           {Snapshot{Controller: id(1, 1), Project: &Project{Fingerprint: "l5x1:a"}}, Snapshot{}, RelationUnknown, RelationUnknown},
		"same":          {Snapshot{Controller: id(1, 1), Project: &Project{Fingerprint: "l5x1:a"}}, Snapshot{Controller: id(1, 2), Project: &Project{Fingerprint: "l5x1:a"}}, RelationSame, RelationSame},
		"different":     {Snapshot{Controller: id(1, 1), Project: &Project{Fingerprint: "l5x1:a"}}, Snapshot{Controller: id(2, 1), Project: &Project{Fingerprint: "l5x1:b"}}, RelationDifferent, RelationDifferent},
		"other version": {Snapshot{Project: &Project{Fingerprint: "l5x1:a"}}, Snapshot{Project: &Project{Fingerprint: "l5x2:a"}}, RelationUnknown, RelationUnknown},
	} {
		for _, s := range []*Snapshot{&tc.a, &tc.b} {
			s.Tags = []Tag{tag("T", "DINT", v("1"))}
			if s.Project != nil {
				s.Tags[0].Project = &TagProject{Outcome: "compatible"}
			}
		}
		if r := compared(t, &tc.a, &tc.b); r.Identity != tc.identity || r.Project != tc.project || r.Outcome != OutcomeEqual {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

// Of a snapshot that a program put together and that is not in order nothing is
// said, on whichever side it is: neither that it is equal nor that it differs.
func TestCompareOutOfOrder(t *testing.T) {
	good := snap([]Type{motor}, tag("T", "Motor", v("5", v("1", "2"))))
	odd := tag("T", "DINT", v("1"))
	odd.Access = 9
	for name, bad := range map[string]*Snapshot{
		"none":               nil,
		"no tag":             {},
		"no type":            snap(nil, tag("T", "Motor", v("5", v("1", "2")))),
		"a type in two tags": snap(nil, tag("A", "Foo", v("1")), tag("B", "Foo", v("2"))),
		"another value":      snap([]Type{motor}, tag("T", "Motor", v("5"))),
		"an element less":    snap([]Type{motor}, tag("T", "Motor", v("5", v("1")))),
		"no members":         snap([]Type{motor}, tag("T", "Motor", v())),
		"a dimension of 0":   snap(nil, tag("T", "INT", v("1"), 0)),
		"below 0":            snap(nil, tag("T", "INT", v(v("1")), 1, -1)),
		"no dimension":       snap(nil, Tag{Name: "T", Type: "DINT", Dims: []int{}, Value: v("1")}),
		"no value":           snap(nil, tag("T", "DINT", Value{})),
		"a tag twice":        snap(nil, tag("T", "DINT", v("1")), tag("T", "DINT", v("3"))),
		"a member twice":     snap([]Type{{"Y", []Member{{"A", "DINT", 0}, {"A", "DINT", 0}}}}, tag("T", "Y", v(v("1"), v("2")))),
		"an access":          snap(nil, odd),
	} {
		for _, pair := range [][2]*Snapshot{{good, bad}, {bad, good}, {bad, bad}} {
			if r, err := Compare(pair[0], pair[1]); !errors.Is(err, ErrFormat) || r != nil {
				t.Errorf("%s: %+v, %v", name, r, err)
			}
		}
	}
}

func TestStringsOfOutcomes(t *testing.T) {
	got := []string{SchemaIndeterminate.String(), SchemaCompatible.String(), SchemaIncompatible.String(), Schema(9).String(), ValuesIndeterminate.String(), ValuesEqual.String(), ValuesChanged.String(),
		RelationUnknown.String(), RelationSame.String(), RelationDifferent.String()}
	want := []string{"indeterminate", "compatible", "incompatible", "incompatible", "indeterminate", "equal", "changed", "unknown", "same", "different"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%q", got)
	}
}

// Two looks at a running controller, with a change of values and then of the
// tags between them.
func TestCompareLive(t *testing.T) {
	f := serve(t)
	f.fill(t)
	tags := []string{"Shapes", "Named1", "Grid"}
	before := f.take(t, tags...)
	data := slices.Concat(shape(0), shape(1), shape(2), shape(3))
	copy(data[2*56+16:], []byte{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F})
	f.set(t, "Shapes", logix.Value{Handle: 0x2010, Count: 4, Data: data}, nil)
	r := compared(t, before, f.take(t, tags...))
	if r.Outcome != OutcomeDifferent || r.Schema != SchemaCompatible || r.Values != ValuesChanged || r.Identity != RelationSame {
		t.Errorf("%+v", r)
	}
	wantDiffs(t, &r.Tags[2], "value Shapes[1,0].Points[1].X 2 > 9223372036854775807")
	other := logix.NewTagServer()
	must(t, other.AddTag("Grid", cip.TypeINT, 3, 2))
	must(t, f.ts.Replace(other))
	r = compared(t, before, f.take(t, tags...))
	if got := []Outcome{r.Tags[0].Outcome, r.Tags[1].Outcome, r.Tags[2].Outcome}; !reflect.DeepEqual(got, []Outcome{OutcomeIncompatible, OutcomeMissing, OutcomeMissing}) {
		t.Errorf("%v", got)
	}
}
