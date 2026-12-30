// SPDX-License-Identifier: MIT

package l5x

import (
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func TestLookup(t *testing.T) {
	p := readFile(t, demo)
	for _, tc := range []struct {
		program, name string
		full, typ     string
		dims          []int
		access, whole Access
		constant      Flag
		writable      bool
	}{
		{"", "LineSpeed", "LineSpeed", "DINT", nil, AccessReadWrite, AccessReadWrite, No, true},
		{"", "linespeed.31", "LineSpeed.31", "BOOL", nil, AccessReadWrite, AccessReadWrite, No, true},
		{"Main", "LineSpeed", "Program:Main.LineSpeed", "INT", nil, AccessReadWrite, AccessReadWrite, No, true},
		{"main", "totals[002]", "Totals[2]", "DINT", nil, AccessReadWrite, AccessReadWrite, No, true},
		{"", "Totals", "Totals", "DINT", []int{3}, AccessReadWrite, AccessReadWrite, No, true},
		{"", "MaxSpeed", "MaxSpeed", "DINT", nil, AccessReadWrite, AccessReadWrite, Yes, false},
		{"", "Produced", "Produced", "DINT", nil, AccessReadOnly, AccessReadOnly, No, false},
		{"", "Secret", "Secret", "DINT", nil, AccessNone, AccessNone, No, false},
		{"", "pump.limit.HIGH", "Pump.Limit.High", "REAL", nil, AccessReadWrite, AccessReadWrite, No, true},
		{"", "Pump", "Pump", "Motor", nil, AccessReadWrite, AccessReadOnly, No, false},
		{"", "Pump.Faulted", "Pump.Faulted", "BOOL", nil, AccessReadOnly, AccessReadOnly, No, false},
		{"", "Fans[1].Hours[3]", "Fans[1].Hours[3]", "INT", nil, AccessReadOnly, AccessReadOnly, No, false},
		{"", "Fans[1].Hours", "Fans[1].Hours", "INT", []int{4}, AccessReadOnly, AccessReadOnly, No, false},
		{"", "Label.LEN", "Label.LEN", "DINT", nil, AccessReadWrite, AccessReadWrite, No, true},
		{"", "Label.data[81].7", "Label.DATA[81].7", "BOOL", nil, AccessReadWrite, AccessReadWrite, No, true},
		{"", "PumpSpeed", "Pump.Speed", "DINT", nil, AccessReadWrite, AccessReadWrite, No, true},
		{"", "PumpFaulted", "Pump.Faulted", "BOOL", nil, AccessReadOnly, AccessReadOnly, No, false},
		{"", "FirstTotal", "Totals[0]", "DINT", nil, AccessReadOnly, AccessReadOnly, No, false},
		{"Main", "Speed", "Pump.Speed", "DINT", nil, AccessReadOnly, AccessReadOnly, No, false},
		{"Main", "Speed.0", "Pump.Speed.0", "BOOL", nil, AccessReadOnly, AccessReadOnly, No, false},
	} {
		r, err := p.Lookup(tc.program, tc.name)
		if err != nil {
			t.Errorf("%s: %v", scoped(tc.program, tc.name), err)
			continue
		}
		if r.Name() != tc.full || r.Type != tc.typ || !reflect.DeepEqual(r.Dims, tc.dims) || r.Access != tc.access ||
			r.Whole != tc.whole || r.Constant != tc.constant || r.Writable() != tc.writable {
			t.Errorf("%s: %s %+v", scoped(tc.program, tc.name), r.Name(), r)
		}
	}
	for _, x := range append(append([]Tag{}, p.Tags...), p.Programs[0].Tags...) {
		if (x.Kind == TagAlias) != (x.Target != nil) {
			t.Errorf("%s: target %+v", x.Name, x.Target)
		}
	}
}

func TestLookupRefuses(t *testing.T) {
	p := project(t, types(motorType)+tags(
		baseTag("N", "DINT", "", "")+baseTag("R", "REAL", "", "")+baseTag("F", "BOOL", "", "")+
			baseTag("Grid", "DINT", `Dimensions="2 3"`, "")+baseTag("M", "Motor", "", "")+
			baseTag("S", "STRING", "", "")+baseTag("T", "TIMER", "", "")+baseTag("U", "Odd", "", "")))
	for name, want := range map[string]error{
		"X": ErrNotFound, "": ErrNotFound, "N.32": ErrNotFound, "N.X": ErrNotFound, "N.256": ErrNotFound, "N.1.1": ErrNotFound,
		"R.0": ErrNotFound, "F.0": ErrNotFound, "N[0]": ErrNotFound, "Grid[1]": ErrNotFound, "Grid[2,0]": ErrNotFound,
		"Grid[0,0": ErrNotFound, "Grid[0,-1]": ErrNotFound, "Grid.0": ErrNotFound, "Grid[0,0]X": ErrNotFound,
		"N.": ErrNotFound, "M..Speed": ErrNotFound, "M.Speed.X": ErrNotFound, "M.Nothing": ErrNotFound,
		"S.X": ErrUnresolved, "U.LEN": ErrNotFound, "T.PRE": ErrUnresolved, "Local:1:I.Data.0": ErrUnresolved, `\Main.X`: ErrUnresolved,
		strings.Repeat("a", 513): ErrLimit,
	} {
		if r, err := p.Lookup("", name); !errors.Is(err, want) {
			t.Errorf("%q: %+v, %v; want %v", name, r, err, want)
		}
	}
	if _, err := p.Lookup("Nowhere", "N"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown program: %v", err)
	}
	if _, ok := p.Tag("Nowhere", "N"); ok {
		t.Error("a tag of an unknown program")
	}
	r, err := p.Lookup("", "T")
	if err != nil || r.Access != AccessReadWrite || r.Whole != AccessUnknown || r.Writable() {
		t.Errorf("a type that is not described: %+v, %v", r, err)
	}
}

// The access of a name is the least one on the way, and an unknown one
// permits nothing.
func TestLeastAccess(t *testing.T) {
	u, rw, ro, no := AccessUnknown, AccessReadWrite, AccessReadOnly, AccessNone
	for _, tc := range [][3]Access{
		{rw, rw, rw}, {rw, ro, ro}, {ro, no, no}, {rw, no, no}, {u, rw, u}, {u, ro, u}, {u, no, no}, {u, u, u}, {ro, ro, ro},
	} {
		if got := least(tc[0], tc[1]); got != tc[2] {
			t.Errorf("least(%v, %v) = %v", tc[0], tc[1], got)
		}
		if got := least(tc[1], tc[0]); got != tc[2] {
			t.Errorf("least(%v, %v) = %v", tc[1], tc[0], got)
		}
	}
	member := func(name, typ, access string) string {
		return `<Member Name="` + name + `" DataType="` + typ + `" ` + access + `/>`
	}
	p := project(t, types(
		dataType("Outer", memberOf("In", "Inner", "")+memberOf("Open", "Plain", ""))+
			dataType("Inner", memberOf("A", "DINT", "")+member("B", "DINT", `ExternalAccess="None"`))+
			dataType("Plain", memberOf("A", "DINT", ""))+
			dataType("Silent", member("A", "DINT", ""))+
			dataType("Timed", memberOf("T", "TIMER", "")))+
		tags(baseTag("O", "Outer", "", "")+baseTag("S", "Silent", "", "")+baseTag("T", "Timed", "", "")+
			`<Tag Name="C" TagType="Consumed" DataType="Plain" ExternalAccess="Read/Write"/>`+
			`<Tag Name="CA" TagType="Alias" AliasFor="C" Constant="false" ExternalAccess="Read/Write"/>`+
			`<Tag Name="KA" TagType="Alias" AliasFor="O.Open" Constant="true" ExternalAccess="Read/Write"/>`+
			`<Tag Name="NA" TagType="Alias" AliasFor="O.Open"/>`))
	for name, want := range map[string]struct {
		access, whole Access
		constant      Flag
	}{
		"O": {rw, no, No}, "O.In": {rw, no, No}, "O.In.A": {rw, rw, No}, "O.In.B": {no, no, No}, "O.Open": {rw, rw, No},
		"S": {rw, u, No}, "S.A": {u, u, No}, "T": {rw, u, No}, "C": {rw, rw, Unknown}, "CA": {rw, rw, Unknown},
		"KA": {rw, rw, Yes}, "NA": {u, u, No},
	} {
		r, err := p.Lookup("", name)
		if err != nil || r.Access != want.access || r.Whole != want.whole || r.Constant != want.constant {
			t.Errorf("%s: %v %v %v, %v", name, r.Access, r.Whole, r.Constant, err)
		}
		if w := want.whole == rw && want.constant == No; r.Writable() != w {
			t.Errorf("%s: writable %v", name, r.Writable())
		}
	}
}

// An alias whose target the file does not describe stays one, with the reason.
// Only in a whole project is a missing target a contradiction.
func TestUnresolvedAliases(t *testing.T) {
	content := tags(aliasTag("Input", "Local:1:I.Data.0") + aliasTag("Gone", "Missing") + aliasTag("Next", "Gone") +
		aliasTag("Other", `\Main.Speed`) + baseTag("N", "DINT", "", "") + aliasTag("Bit", "N.40") +
		`<Tag Name="V" TagType="Alias" AliasFor="N" ExternalAccess="Read/Write">` + decorated(single("DINT", "1")) + `</Tag>`)
	want := []string{
		"info alias-unresolved Input: the target Local:1:I.Data.0: a tag of a module",
		`warning alias-unresolved Gone: the target Missing: no tag "Missing"`,
		`warning alias-unresolved Next: the target Gone: no tag "Missing"`,
		`info alias-unresolved Other: the target \Main.Speed: the name of another program is not followed`,
		"warning alias-unresolved Bit: the target N.40: no bit 40 in a value of the type DINT",
	}
	p := project(t, content)
	if got := problems(p); !reflect.DeepEqual(got, want) {
		t.Errorf("problems\n%s", strings.Join(got, "\n"))
	}
	if v := tag(t, p, "", "V"); v.Target == nil || v.Value.State != NotUnderstood {
		t.Errorf("%+v", v)
	}
	part, err := Parse(strings.NewReader(strings.Replace(fileStart+content+fileEnd, `ContainsContext="false"`, `ContainsContext="true"`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range part.Problems {
		if x.Severity != Info {
			t.Errorf("in a part: %+v", x)
		}
	}
}

// A chain of aliases ends at the storage, and the names on the way add up.
func TestAliasChain(t *testing.T) {
	p := project(t, types(motorType)+tags(
		baseTag("M", "Motor", `Dimensions="2 2"`, "")+aliasTag("Row", "M[1,0]")+aliasTag("H", "row.hours")+
			`<Tag Name="First" TagType="Alias" AliasFor="H[0]" ExternalAccess="Read Only"/>`+aliasTag("Bit", "First.3")))
	r := tag(t, p, "", "Bit").Target
	if r == nil || r.Name() != "M[1,0].Hours[0].3" || r.Type != "BOOL" || r.Access != AccessReadOnly || r.Tag != tag(t, p, "", "M") {
		t.Errorf("%+v", r)
	}
}

func TestTypeKinds(t *testing.T) {
	p := project(t, types(motorType)+`<AddOnInstructionDefinitions><AddOnInstructionDefinition Name="Mix"/></AddOnInstructionDefinitions>`)
	for name, want := range map[string]TypeKind{
		"dint": TypeAtomic, "LDT": TypeAtomic, "string": TypeString, "SHORT": TypeString, "motor": TypeUser,
		"MIX": TypeInstruction, "AB:1756_DI:I:0": TypeModule, "TIMER": TypeUnknown, "": TypeUnknown,
	} {
		if got := p.TypeKind(name); got != want {
			t.Errorf("%q: %v, want %v", name, got, want)
		}
	}
}

// Hidden storage is not writable, and what is in a type of a class or family
// without a known meaning has an unknown access.
func TestLookupHiddenAndUnrecognized(t *testing.T) {
	members := `<Members><Member Name="H" DataType="SINT" Hidden="true" ExternalAccess="Read/Write"/><Member Name="B" DataType="BIT" Target="H" BitNumber="1" ExternalAccess="Read/Write"/><Member Name="N" DataType="DINT" ExternalAccess="Read/Write"/></Members></DataType>`
	p := project(t, types(`<DataType Name="Good" Family="NoFamily" Class="User">`+members+`<DataType Name="Odd" Family="NoFamily" Class="Other">`+members+
		`<DataType Name="Has" Family="NoFamily" Class="User"><Members><Member Name="O" DataType="Odd" ExternalAccess="Read/Write"/><Member Name="G" DataType="Good" ExternalAccess="Read/Write"/></Members></DataType>`)+
		tags(`<Tag Name="Good1" TagType="Base" DataType="Good" ExternalAccess="Read/Write" Constant="false"/>`+`<Tag Name="Has1" TagType="Base" DataType="Has" ExternalAccess="Read/Write" Constant="false"/>`+`<Tag Name="A" TagType="Alias" AliasFor="Good1.H" ExternalAccess="Read/Write"/>`))
	for name, want := range map[string]struct {
		access, whole    Access
		hidden, writable bool
	}{
		"Good1":     {AccessReadWrite, AccessReadWrite, false, true},
		"Good1.B":   {AccessReadWrite, AccessReadWrite, false, true},
		"Good1.H":   {AccessReadWrite, AccessReadWrite, true, false},
		"Good1.H.1": {AccessReadWrite, AccessReadWrite, true, false},
		"A":         {AccessReadWrite, AccessReadWrite, true, false},
		"Has1":      {AccessReadWrite, AccessUnknown, false, false},
		"Has1.G.N":  {AccessReadWrite, AccessReadWrite, false, true},
		"Has1.O":    {AccessReadWrite, AccessUnknown, false, false},
		"Has1.O.N":  {AccessUnknown, AccessUnknown, false, false},
	} {
		r, err := p.Lookup("", name)
		if err != nil || r.Access != want.access || r.Whole != want.whole || r.Hidden != want.hidden || r.Writable() != want.writable {
			t.Errorf("%s: %s, whole %s, hidden %t, writable %t, %v", name, r.Access, r.Whole, r.Hidden, r.Writable(), err)
		}
	}
	if got := problems(p); len(got) != 1 || got[0] != `warning class-unknown Odd: the class "Other" with the family "NoFamily" has no known meaning` {
		t.Errorf("%q", got)
	}
}

// What a file or a caller writes cannot end a line of a message, nor drive a
// terminal.
func TestMessagesAreGraphic(t *testing.T) {
	const bad = "X&#10;Y&#9;\u202eZ\u009b31m"
	p := project(t, types(`<DataType Name="T" Family="`+bad+`" Class="`+bad+`"><Members><Member Name="M" DataType="`+bad+`" ExternalAccess="`+bad+`"/></Members></DataType>`)+
		tags(`<Tag Name="A" TagType="Base" DataType="`+bad+`" ExternalAccess="`+bad+`" Usage="`+bad+`" Constant="`+bad+`"><Data Format="`+bad+`">1</Data></Tag>`+`<Tag Name="B" TagType="Alias" AliasFor="`+bad+`" ExternalAccess="Read/Write"/>`+baseTag("C", "DINT", `Class="`+bad+`"`, "")))
	var texts []string
	for _, x := range p.Problems {
		texts = append(texts, x.Msg)
	}
	for _, x := range p.Excluded {
		texts = append(texts, x.Reason)
	}
	for _, name := range []string{"A.x", "A\n\u202e", "B", "A.\x1b[2J"} {
		_, err := p.Lookup("", name)
		if err == nil {
			t.Fatalf("%q was found", name)
		}
		texts = append(texts, err.Error())
	}
	if len(texts) < 12 {
		t.Errorf("only %d messages: %q", len(texts), texts)
	}
	for _, s := range texts {
		if strings.ContainsFunc(s, func(r rune) bool { return !strconv.IsGraphic(r) }) {
			t.Errorf("%q", s)
		}
	}
}
