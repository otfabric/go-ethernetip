// SPDX-License-Identifier: MIT

package l5x

import (
	"errors"
	"io"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
)

func TestNotAnL5XFile(t *testing.T) {
	for _, tc := range []struct {
		file, msg string
		err       error
	}{
		{"", "no element RSLogix5000Content", ErrSyntax},
		{"\uFEFF", "no element RSLogix5000Content", ErrSyntax},
		{"ab", "text before the root", ErrSyntax},
		{"some text", "", ErrSyntax},
		{"text <RSLogix5000Content/>", "text before the root", ErrSyntax},
		{"<Project/>", `"Project", not RSLogix5000Content`, ErrSyntax},
		{`<x:RSLogix5000Content xmlns:x="u" SchemaRevision="1.0"/>`, "u:RSLogix5000Content", ErrSyntax},
		{"<!DOCTYPE a [<!ENTITY b 'c'>]><RSLogix5000Content/>", "declaration", ErrSyntax},
		{`<?xml version="1.0" encoding="UTF-16"?><RSLogix5000Content/>`, "encoding", ErrSyntax},
		{fileStart, "unexpected EOF", ErrSyntax},
		{fileStart + "&b;" + fileEnd, "invalid character entity", ErrSyntax},
		{fileStart + "<Tags></Tag>" + fileEnd, "", ErrSyntax},
		{fileStart + `<Tags a="1" a="2"/>` + fileEnd, "attribute a is given twice", ErrSyntax},
		{fileStart + fileEnd + "<More/>", "after the root", ErrSyntax},
		{fileStart + fileEnd + "more", "after the root", ErrSyntax},
		{`<RSLogix5000Content><Controller/></RSLogix5000Content>`, `"", not 1.0`, ErrUnsupported},
		{`<RSLogix5000Content SchemaRevision="2.0"><Controller/></RSLogix5000Content>`, `"2.0", not 1.0`, ErrUnsupported},
		{`<RSLogix5000Content SchemaRevision="1.0"/>`, "no element Controller", ErrInvalid},
		{fileStart + `</Controller><Controller/></RSLogix5000Content>`, "a second element Controller", ErrInvalid},
	} {
		fails(t, tc.file, tc.err, tc.msg)
	}
}

func TestContradictions(t *testing.T) {
	instructions := func(name string) string {
		return `<AddOnInstructionDefinitions><AddOnInstructionDefinition Name="` + name + `"/></AddOnInstructionDefinitions>`
	}
	bit := func(target, n string) string {
		return memberOf("B"+n+target, "BIT", `Target="`+target+`" BitNumber="`+n+`"`)
	}
	host := memberOf("H", "SINT", `Hidden="true"`)
	for _, tc := range []struct{ content, msg string }{
		{types(dataType("", "")), "DataType has no valid name"},
		{types(dataType("A.B", "")), `"A.B"`},
		{types(dataType("A", "") + dataType("a", "")), "used twice"},
		{types(dataType("Dint", "")), "predefined type"},
		{types(dataType("STRING", "")), "predefined type"},
		{types(dataType("A", memberOf("M", "DINT", "")+memberOf("m", "DINT", ""))), "used twice in the type"},
		{types(dataType("A", memberOf("M", "", ""))), "no data type"},
		{types(dataType("A", memberOf("M[1]", "DINT", ""))), "Member has no valid name"},
		{types(dataType("A", memberOf("M", "DINT", `Dimension="-1"`))), "the dimension"},
		{types(dataType("A", memberOf("M", "DINT", `Dimension="1,2"`))), "the dimension"},
		{types(dataType("A", memberOf("M", "DINT", `Hidden="1"`))), `the attribute Hidden is "1"`},
		{types(dataType("A", "")) + instructions("a"), "used twice"},
		{instructions("A") + instructions("a"), "used twice"},
		{types(dataType("A", memberOf("M", "A", ""))), "contains itself"},
		{types(dataType("A", memberOf("M", "B", "")) + dataType("B", memberOf("M", "a", `Dimension="2"`))), "contains itself"},
		{types(dataType("A", memberOf("M", "BIT", ""))), "a BIT without its host"},
		{types(dataType("A", host+memberOf("M", "BIT", `Target="H"`))), "a BIT without its host"},
		{types(dataType("A", host+memberOf("M", "BIT", `Target="H" BitNumber="0" Dimension="2"`))), "a BIT without its host"},
		{types(dataType("A", bit("H", "0"))), "no hidden integer"},
		{types(dataType("A", memberOf("H", "SINT", "")+bit("H", "0"))), "no hidden integer"},
		{types(dataType("A", memberOf("H", "REAL", `Hidden="true"`)+bit("H", "0"))), "no hidden integer"},
		{types(dataType("A", host+bit("H", "8"))), "no hidden integer"},
		{types(dataType("A", host+bit("H", "3")+memberOf("Same", "BIT", `Target="h" BitNumber="3"`))), "the bit of the host is used twice"},
		{tags(baseTag("", "DINT", "", "")), "Tag has no valid name"},
		{tags(baseTag("A", "", "", "")), "neither a data type nor"},
		{tags(aliasTag("A", "")), "neither a data type nor"},
		{tags(baseTag("A", "DINT", "", "") + baseTag("a", "INT", "", "")), "used twice in its scope"},
		{tags(baseTag("A", "DINT", `Dimensions="0"`, "")), "the dimensions"},
		{tags(baseTag("A", "DINT", `Dimensions="1 2 3 4"`, "")), "the dimensions"},
		{tags(baseTag("A", "DINT", `Dimensions="65536 65536"`, "")), "the dimensions"},
		{tags(baseTag("A", "DINT", `Dimensions="2,2"`, "")), "the dimensions"},
		{tags(aliasTag("A", "A")), "an alias of itself"},
		{tags(aliasTag("A", "B.X") + aliasTag("B", "c[1]") + aliasTag("C", "A")), "an alias of itself"},
		{`<Programs><Program/></Programs>`, "Program has no valid name"},
		{`<Programs><Program Name="M"/><Program Name="m"/></Programs>`, "used twice"},
		{`<Programs><Program Name="M">` + tags(aliasTag("A", "A")) + `</Program></Programs>`, "an alias of itself"},
		{`<Programs><Program Name="M">` + tags(baseTag("A", "DINT", "", "")+baseTag("A", "DINT", "", "")) + `</Program></Programs>`, `"Program:M.A"`},
	} {
		fails(t, fileStart+tc.content+fileEnd, ErrInvalid, tc.msg)
	}
}

// Each limit holds at its value and fails above it.
func TestLimits(t *testing.T) {
	nested := func(n int) string {
		s := ""
		for i := range n {
			inner := "DINT"
			if i > 0 {
				inner = "T" + string(rune('A'+i-1))
			}
			s += dataType("T"+string(rune('A'+i)), memberOf("M", inner, ""))
		}
		return types(s)
	}
	reversed := func(n int) string { // the outermost type first
		s := ""
		for i := n - 1; i >= 0; i-- {
			inner := "DINT"
			if i > 0 {
				inner = "T" + string(rune('A'+i-1))
			}
			s += dataType("T"+string(rune('A'+i)), memberOf("M", inner, ""))
		}
		return types(s)
	}
	chain := tags(baseTag("Z", "DINT", "", "") + aliasTag("A", "B") + aliasTag("B", "C") + aliasTag("C", "Z"))
	values := tags(baseTag("Z", "DINT", `Dimensions="2"`,
		decorated(`<Array DataType="DINT" Dimensions="2"><Element Index="[0]" Value="1"/><Element Index="[1]" Value="2"/></Array>`)))
	size := int64(len(fileStart + fileEnd))
	for name, tc := range map[string]struct {
		content  string
		at, over Limits
	}{
		"file":                     {"", Limits{FileSize: size}, Limits{FileSize: size - 1}},
		"file start":               {"", Limits{FileSize: size}, Limits{FileSize: 1}},
		"depth":                    {tags(baseTag("A", "DINT", "", "")), Limits{Depth: 4}, Limits{Depth: 3}},
		"skipped":                  {"<A><B><C/></B></A>", Limits{Depth: 5}, Limits{Depth: 4}},
		"programs":                 {`<Programs><Program Name="A"/><Program Name="B"/></Programs>`, Limits{Components: 2}, Limits{Components: 1}},
		"modules":                  {`<Modules><Module Name="A"/><Module Name="B"/></Modules>`, Limits{Components: 2}, Limits{Components: 1}},
		"types":                    {nested(2), Limits{Types: 2}, Limits{Types: 1}},
		"members":                  {nested(2), Limits{Members: 2}, Limits{Members: 1}},
		"tags":                     {tags(baseTag("A", "DINT", "", "") + baseTag("B", "DINT", `Class="Safety"`, "")), Limits{Tags: 2}, Limits{Tags: 1}},
		"values":                   {values, Limits{Values: 3}, Limits{Values: 2}},
		"text":                     {"<Description>1234</Description>", Limits{Text: 4}, Limits{Text: 3}},
		"text of a value":          {tags(baseTag("A", "DINT", "", decorated(single("DINT", "1234")))), Limits{Text: 4}, Limits{Text: 3}},
		"name":                     {tags(baseTag("ABCDEFGHIJ", "DINT", "", "")), Limits{NameLength: 10}, Limits{NameLength: 9}},
		"nesting":                  {nested(3), Limits{Nesting: 3}, Limits{Nesting: 2}},
		"nesting, outermost first": {reversed(3), Limits{Nesting: 3}, Limits{Nesting: 2}},
		"aliases":                  {chain, Limits{AliasDepth: 3}, Limits{AliasDepth: 2}},
	} {
		if _, err := Parse(strings.NewReader(fileStart+tc.content+fileEnd), WithLimits(tc.at)); err != nil {
			t.Errorf("%s: at the limit: %v", name, err)
		}
		if _, err := Parse(strings.NewReader(fileStart+tc.content+fileEnd), WithLimits(tc.over)); !errors.Is(err, ErrLimit) {
			t.Errorf("%s: above the limit: %v", name, err)
		}
	}
	attributes := strings.Builder{}
	for i := range maxAttributes + 1 {
		attributes.WriteString(" a" + strings.Repeat("b", i) + `=""`)
	}
	fails(t, fileStart+"<A"+attributes.String()+"/>"+fileEnd, ErrLimit, "attributes")
}

// Every attribute that is kept is within the length of a name.
func TestLongAttributes(t *testing.T) {
	long := strings.Repeat("a", 65)
	limit := WithLimits(Limits{NameLength: 64})
	attribute := func(element, name string) string { return "<" + element + " " + name + `="` + long + `"/>` }
	named := func(element, name string) string { return "<" + element + ` Name="N" ` + name + `="` + long + `"/>` }
	member := func(name string) string {
		return `<Member Name="N" DataType="BIT" BitNumber="0" ` + name + `="` + long + `"/>`
	}
	aTag := func(name string) string { return `<Tag Name="N" TagType="Base" ` + name + `="` + long + `"/>` }
	value := func(s string) string { return tags(baseTag("A", "T", "", decorated(s))) }
	for _, content := range []string{
		types(attribute("DataType", "Name")), types(named("DataType", "Family")), types(named("DataType", "Class")),
		types(dataType("T", attribute("Member", "Name"))), types(dataType("T", member("Radix"))), types(dataType("T", member("Target"))),
		types(dataType("T", `<Member Name="N" DataType="`+long+`"/>`)),
		tags(attribute("Tag", "Name")), tags(aTag("DataType")), tags(aTag("AliasFor")),
		tags(baseTag("A", "DINT", `Radix="`+long+`"`, "")), tags(baseTag("A", "DINT", `Usage="`+long+`"`, "")),
		tags(baseTag("A", "DINT", "", attribute("Data", "Format"))),
		"<Programs>" + attribute("Program", "Name") + "</Programs>", "<Modules>" + attribute("Module", "Name") + "</Modules>",
		value(attribute("Structure", "DataType")), value(structure("T", attribute("DataValueMember", "Name"))),
		value(array("T", "1", `<Element Index="[0]">`+attribute("Structure", "DataType")+"</Element>")),
	} {
		fails(t, fileStart+content+fileEnd, ErrLimit, "more than 64 octets", limit)
	}
	for _, name := range []string{"Name", "ProcessorType", "MajorRev", "MinorRev"} {
		fails(t, `<RSLogix5000Content SchemaRevision="1.0">`+attribute("Controller", name)+`</RSLogix5000Content>`, ErrLimit, name, limit)
	}
	fails(t, attribute("RSLogix5000Content", "TargetName"), ErrLimit, "TargetName", limit)
}

// The records of a value are counted wherever they are.
func TestValuesAreCountedEverywhere(t *testing.T) {
	limit := WithLimits(Limits{Values: 1})
	x := `<DataValueMember Name="X" DataType="DINT" Value="1"/>`
	for _, content := range []string{
		tags(baseTag("A", "DINT", "", decorated(single("DINT", "1"))) + baseTag("B", "STRING", "", text("1", "'a'"))),
		tags(baseTag("A", "Pair", "", decorated(structure("Pair", x)))),
		tags(baseTag("A", "Pair", `Dimensions="1"`, decorated(array("Pair", "1", `<Element Index="[0]">`+structure("Pair", "")+`</Element>`)))),
	} {
		fails(t, fileStart+content+fileEnd, ErrLimit, "more than 1 values", limit)
	}
}

// A limit that is not positive is the default.
func TestLimitsKeepDefaults(t *testing.T) {
	got := DefaultLimits()
	WithLimits(Limits{Tags: 5, Depth: -1})(&got)
	want := DefaultLimits()
	want.Tags = 5
	if got != want {
		t.Errorf("%+v", got)
	}
}

func TestReadErrors(t *testing.T) {
	broken := errors.New("broken")
	for _, r := range []io.Reader{
		iotest.ErrReader(broken),
		io.MultiReader(strings.NewReader("<R"), iotest.ErrReader(broken)),
		io.MultiReader(strings.NewReader(fileStart), iotest.ErrReader(broken)),
		io.MultiReader(strings.NewReader(fileStart+fileEnd), iotest.ErrReader(broken)),
	} {
		if _, err := Parse(r); !errors.Is(err, broken) || errors.Is(err, ErrSyntax) {
			t.Errorf("%v", err)
		}
	}
}

// How the file arrives and whether it starts with a byte order mark changes
// nothing but the digest and the size.
func TestReaderAndByteOrderMark(t *testing.T) {
	text := fileStart + tags(baseTag("A", "DINT", "", decorated(single("DINT", "5")))) + fileEnd
	want, err := Parse(strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []io.Reader{
		iotest.OneByteReader(strings.NewReader(text)),
		iotest.DataErrReader(strings.NewReader(text)),
		iotest.HalfReader(strings.NewReader("\uFEFF" + text)),
	} {
		got, err := Parse(r)
		if err != nil {
			t.Fatal(err)
		}
		if got.Source.Size == want.Source.Size+3 && got.Source.SHA256 != want.Source.SHA256 {
			got.Source = want.Source
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%+v\n%+v", got, want)
		}
	}
}

func TestErrorText(t *testing.T) {
	_, err := Parse(strings.NewReader(fileStart + "\n" + tags(baseTag("A", "", "", "")) + fileEnd))
	if want := `l5x: invalid project: line 2: "A": neither a data type nor the target of an alias`; err == nil || err.Error() != want {
		t.Errorf("%v, want %s", err, want)
	}
	var e *Error
	if !errors.As(err, &e) || e.Line != 2 || e.Where != "A" {
		t.Errorf("%+v", e)
	}
}

// What is left out is listed: safety parts, tags of an unknown kind, encoded
// content, and everything that is not read, by its element.
func TestLeftOut(t *testing.T) {
	p := project(t, `<Description> d </Description>`+
		types(`<EncodedData/>`+dataType("A", ""))+
		`<Modules><Module Name="Local" Use="Context"/><Other/></Modules>`+
		`<AddOnInstructionDefinitions><AddOnInstructionDefinition Name="Mix"/><EncodedData EncodedType="AddOnInstructionDefinition" Name="Hid"/><EncodedData/></AddOnInstructionDefinitions>`+
		tags(baseTag("S", "DINT", `Class="Safety"`, decorated(single("DINT", "1")))+
			`<Tag Name="N" DataType="DINT"/><Tag Name="G" TagType="Ghost" DataType="DINT"/>`+
			baseTag("A", "Hid", "", "<ForceData/><ForceData/>"))+
		`<Programs><Program Name="Safe" Class="Safety"><Tags/></Program>`+
		`<Program Name="Main" Class="Standard"><Description>m</Description><ChildPrograms/>`+
		`<Routines><Routine/><Routine/></Routines></Program></Programs>`+
		`<Tasks><Task/></Tasks><x:Tags xmlns:x="u"/>`)
	if p.Controller.Description != "d" || p.Programs[0].Description != "m" {
		t.Errorf("descriptions %q, %q", p.Controller.Description, p.Programs[0].Description)
	}
	want := []Exclusion{
		{"S", ExcludedSafety, "a safety tag", 1},
		{"N", ExcludedTagType, `the tag type "" has no known meaning`, 1},
		{"G", ExcludedTagType, `the tag type "Ghost" has no known meaning`, 1},
		{"Program:Safe", ExcludedSafety, "a safety program", 1},
	}
	if !reflect.DeepEqual(p.Excluded, want) {
		t.Errorf("excluded %v", p.Excluded)
	}
	skipped := []Skipped{
		{"AddOnInstructionDefinition", 1}, {"ChildPrograms", 1}, {"EncodedData", 3}, {"ForceData", 2},
		{"Module", 1}, {"Other", 1}, {"Routine", 2}, {"Tasks", 1}, {"u:Tags", 1},
	}
	if !reflect.DeepEqual(p.Skipped, skipped) {
		t.Errorf("skipped %v", p.Skipped)
	}
	if !reflect.DeepEqual(p.Instructions, []Component{{"Mix", UseTarget, false, 1}, {"Hid", UseTarget, true, 1}}) ||
		!reflect.DeepEqual(p.Modules, []Component{{"Local", UseContext, false, 1}}) {
		t.Errorf("instructions %v, modules %v", p.Instructions, p.Modules)
	}
	for _, name := range []string{"S", "S.1", "Program:Main"} {
		if _, err := p.Lookup("", name); !errors.Is(err, ErrUnresolved) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := p.Lookup("Safe", "X"); !errors.Is(err, ErrUnresolved) {
		t.Errorf("tag of a safety program: %v", err)
	}
}

// The names of the elements that are skipped cannot fill the memory.
func TestSkippedNamesAreBounded(t *testing.T) {
	b := strings.Builder{}
	for i := range maxSkipped + 10 {
		b.WriteString("<E" + strings.Repeat("x", i%26) + strings.Repeat("y", i/26) + "/>")
	}
	b.WriteString("<" + strings.Repeat("n", DefaultLimits().NameLength+1) + "/>")
	p := project(t, b.String())
	total := 0
	for _, s := range p.Skipped {
		total += s.Count
	}
	if len(p.Skipped) != maxSkipped+1 || total != maxSkipped+11 {
		t.Errorf("%d names, %d elements", len(p.Skipped), total)
	}
}

// What a file leaves out is unknown and listed; nothing is assumed.
func TestUnknownAttributes(t *testing.T) {
	p := project(t, types(`<DataType Name="T"><Members><Member Name="M" DataType="DINT"/></Members></DataType>`)+
		tags(`<Tag Name="A" TagType="Base" DataType="DINT"/>`+
			`<Tag Name="B" TagType="Base" DataType="T" ExternalAccess="read/write" Constant="1" Usage="Shared"/>`+
			`<Tag Name="C" TagType="Consumed" DataType="FOO" ExternalAccess="Read/Write"/>`+
			`<Tag Name="P" TagType="Produced" DataType="foo" ExternalAccess="Read/Write" Constant="false" Usage="Public"/>`))
	want := []string{
		"info class-unknown T: the file does not give the class and the family of the type",
		"info access-unknown T.M: the file does not give the external access",
		"info access-unknown A: the file does not give the external access",
		`warning access-unknown B: the external access "read/write" has no known meaning`,
		`warning constant-unknown B: the attribute Constant is "1"`,
		`warning usage-unknown B: the usage "Shared" of a tag of the controller has no known meaning`,
		`warning usage-unknown P: the usage "Public" of a tag of the controller has no known meaning`,
		"info type-not-described C: the file does not describe the data type FOO",
	}
	if got := problems(p); !reflect.DeepEqual(got, want) {
		t.Errorf("problems\n%s", strings.Join(got, "\n"))
	}
	for name, kind := range map[string]TagKind{"A": TagBase, "C": TagConsumed, "P": TagProduced} {
		if x := tag(t, p, "", name); x.Kind != kind || x.Value.State != NotGiven {
			t.Errorf("%s: %+v", name, x)
		}
	}
	for _, name := range []string{"A", "B", "C", "P"} {
		r, err := p.Lookup("", name)
		if err != nil || r.Writable() {
			t.Errorf("%s: writable %v, %v", name, r.Writable(), err)
		}
	}
	q, err := Parse(strings.NewReader(`<RSLogix5000Content SchemaRevision="1.0" SoftwareRevision="99.00"><Controller/></RSLogix5000Content>`))
	if err != nil || q.Complete() || q.Controller.Use != UseUnspecified || q.Problems[0].Code != ProblemContext || q.Problems[1].Code != ProblemRevision {
		t.Errorf("%+v, %v", q, err)
	}
}

// An InOut parameter stands for a tag that the file does not name, and what a
// usage without a known meaning does is not known. Whatever access the file
// writes for such a tag, and wherever it is on the way, nothing is permitted.
func TestUsagePermitsNothing(t *testing.T) {
	alias := func(name, target, more string) string {
		return `<Tag Name="` + name + `" TagType="Alias" AliasFor="` + target + `" ExternalAccess="Read/Write" ` + more + `/>`
	}
	p := project(t, types(dataType("Pair", memberOf("X", "DINT", "")+memberOf("Y", "DINT", "")))+
		tags(baseTag("G", "DINT", "", "")+baseTag("GU", "DINT", `Usage="Public"`, "")+alias("GA", "G", `Usage="InOut"`))+
		`<Programs><Program Name="M">`+tags(
		baseTag("Q", "DINT", `Usage="Input"`, "")+baseTag("L", "DINT", `Usage="Local"`, "")+
			baseTag("P", "Pair", `Usage="InOut"`, "")+baseTag("S", "DINT", `Usage="Shared"`, "")+baseTag("C", "DINT", `Usage="inout"`, "")+
			`<Tag Name="N" TagType="Base" DataType="DINT" Usage="InOut" Constant="false" ExternalAccess="None"/>`+
			alias("AP", "P", "")+alias("AX", "P.X", "")+alias("AAX", "AP.X", "")+alias("AS", "S", "")+ // to such a tag
			alias("IG", "G", `Usage="InOut"`)+alias("IQ", "Q", `Usage="InOut" Constant="false"`)+alias("SQ", "Q", `Usage="Shared"`)+ // itself one
			alias("AIG", "IG", "")+alias("OQ", "Q", `Usage="Output"`))+`</Program></Programs>`)
	for name, want := range map[string]Access{
		"Q": AccessReadWrite, "Q.3": AccessReadWrite, "L": AccessReadWrite, "G": AccessReadWrite, "OQ": AccessReadWrite,
		"P": AccessUnknown, "P.X": AccessUnknown, "P.X.3": AccessUnknown, "S": AccessUnknown, "C": AccessUnknown, "N": AccessNone,
		"AP": AccessUnknown, "AP.Y": AccessUnknown, "AX": AccessUnknown, "AAX": AccessUnknown, "AS": AccessUnknown,
		"IG": AccessUnknown, "IQ": AccessUnknown, "IQ.3": AccessUnknown, "SQ": AccessUnknown, "AIG": AccessUnknown,
		"GU": AccessUnknown, "GA": AccessUnknown,
	} {
		r, err := p.Lookup("M", name)
		if err != nil || r.Access != want || r.Writable() != (want == AccessReadWrite) {
			t.Errorf("%s: %v, writable %v, %v; want %v", name, r.Access, r.Writable(), err, want)
		}
		if x, ok := p.Tag("M", name); ok && x.Target != nil && x.Target.Access != want {
			t.Errorf("%s: target %v", name, x.Target.Access)
		}
	}
	for name, want := range map[string]string{
		"Program:M.P":  "info usage-unknown Program:M.P: an InOut parameter stands for a tag that is not read",
		"Program:M.IG": "info usage-unknown Program:M.IG: an InOut parameter stands for a tag that is not read",
		"Program:M.S":  `warning usage-unknown Program:M.S: the usage "Shared" has no known meaning`,
		"GU":           `warning usage-unknown GU: the usage "Public" of a tag of the controller has no known meaning`,
	} {
		if !slices.Contains(problems(p), want) {
			t.Errorf("%s: no problem in %q", name, problems(p))
		}
	}
	if tag(t, p, "M", "P").Access != AccessReadWrite || tag(t, p, "M", "IG").Access != AccessReadWrite {
		t.Error("the declaration has lost its own access")
	}
}

// What is left out keeps its name: another declaration with it is a
// contradiction, in either order, and also when both are left out.
func TestExcludedNamesAreTaken(t *testing.T) {
	inProgram := func(s string) string { return `<Programs><Program Name="M">` + tags(s) + `</Program></Programs>` }
	kept := baseTag("Speed", "DINT", "", "")
	program := `<Program Name="Main"/>`
	for what, left := range map[string]string{
		"safety":        baseTag("SPEED", "DINT", `Class="Safety"`, ""),
		"unknown class": baseTag("speed", "DINT", `Class="Other"`, ""),
		"unknown kind":  `<Tag Name="Speed" TagType="Ghost"/>`,
		"alias":         `<Tag Name="Speed" TagType="Alias" AliasFor="X" Class="Safety"/>`,
	} {
		for order, both := range map[string]string{"after": kept + left, "before": left + kept, "twice": left + left} {
			fails(t, fileStart+tags(both)+fileEnd, ErrInvalid, "used twice in its scope")
			fails(t, fileStart+inProgram(both)+fileEnd, ErrInvalid, "used twice in its scope")
			if t.Failed() {
				t.Fatalf("%s, %s", what, order)
			}
		}
		// The same name in another scope is another tag, as for any tag.
		p := project(t, tags(kept)+inProgram(left))
		if r, err := p.Lookup("", "Speed"); err != nil || !r.Writable() {
			t.Errorf("%s: %+v, %v", what, r, err)
		}
		if _, err := p.Lookup("M", "Speed"); !errors.Is(err, ErrUnresolved) {
			t.Errorf("%s: the tag that is left out in the program: %v", what, err)
		}
	}
	for _, left := range []string{`<Program Name="MAIN" Class="Safety"/>`, `<Program Name="main" Class="Other"/>`} {
		for _, both := range []string{program + left, left + program, left + left} {
			fails(t, fileStart+"<Programs>"+both+"</Programs>"+fileEnd, ErrInvalid, "used twice")
		}
	}
}

// A class without a known meaning is not taken for the standard one.
func TestUnknownClass(t *testing.T) {
	p := project(t, tags(baseTag("A", "DINT", `Class="safety"`, "")+baseTag("B", "DINT", `Class=""`, "")+baseTag("C", "DINT", `Class="Standard"`, ""))+
		`<Programs><Program Name="M" Class="Other"/></Programs>`)
	want := []Exclusion{
		{"A", ExcludedClass, `the class "safety" has no known meaning`, 1}, {"B", ExcludedClass, `the class "" has no known meaning`, 1},
		{"Program:M", ExcludedClass, `the class "Other" has no known meaning`, 1},
	}
	if !reflect.DeepEqual(p.Excluded, want) || len(p.Tags) != 1 || len(p.Programs) != 0 {
		t.Errorf("%+v", p.Excluded)
	}
}

// Only a file that says so is the whole of a project.
func TestComplete(t *testing.T) {
	const missing = "info alias-unresolved A: the target X: no tag \"X\""
	for _, tc := range []struct {
		root, controller, content string
		complete                  bool
		contains                  Flag
		problem                   string
	}{
		{`TargetType="Controller" ContainsContext="false"`, `Use="Target"`, "", true, No, ""},
		{`TargetType="Controller" ContainsContext="true"`, `Use="Target"`, "", false, Yes, ""},
		{`TargetType="Controller"`, `Use="Target"`, "", false, Unknown, "info context-unknown : the file does not say whether it contains context"},
		{`TargetType="Controller" ContainsContext=""`, `Use="Target"`, "", false, Unknown, `warning context-unknown : the attribute ContainsContext is ""`},
		{`TargetType="Controller" ContainsContext="False"`, `Use="Target"`, "", false, Unknown, `warning context-unknown : the attribute ContainsContext is "False"`},
		{`TargetType="Controller" ContainsContext="0"`, `Use="Target"`, "", false, Unknown, `warning context-unknown : the attribute ContainsContext is "0"`},
		{`ContainsContext="false"`, `Use="Target"`, "", false, No, ""},
		{`TargetType="controller" ContainsContext="false"`, `Use="Target"`, "", false, No, ""},
		{`TargetType="Program" ContainsContext="false"`, `Use="Target"`, "", false, No, ""},
		{`TargetType="Controller" ContainsContext="false"`, "", "", false, No, ""},
		{`TargetType="Controller" ContainsContext="false"`, `Use="Context"`, "", false, No, "not marked as a target"},
		{`TargetType="Controller" ContainsContext="false"`, `Use="Other"`, "", false, No, "not marked as a target"},
		{`TargetType="Controller" ContainsContext="false"`, `Use="Target"`, `<DataTypes Use="Context"/>`, false, No, "not marked as a target"},
		{`TargetType="Controller" ContainsContext="false"`, `Use="Target"`, `<Modules><Module Name="L" Use="Context"/></Modules>`, false, No, "not marked as a target"},
		{`TargetType="Controller" ContainsContext="false"`, `Use="Target"`, `<Modules><Module Name="L" Use="Target"/></Modules>`, true, No, ""},
	} {
		p, err := Parse(strings.NewReader(`<RSLogix5000Content SchemaRevision="1.0" SoftwareRevision="35.00" ` + tc.root + `><Controller ` + tc.controller + `>` +
			tc.content + tags(aliasTag("A", "X")) + fileEnd))
		if err != nil {
			t.Fatal(err)
		}
		if p.Complete() != tc.complete || p.ContainsContext != tc.contains {
			t.Errorf("%s, %s, %s: complete %v, context %v", tc.root, tc.controller, tc.content, p.Complete(), p.ContainsContext)
		}
		all := strings.Join(problems(p), "\n")
		if !strings.Contains(all, tc.problem) || strings.Contains(all, "context-unknown") != (tc.problem != "") {
			t.Errorf("%s, %s: %s", tc.root, tc.controller, all)
		}
		// Without a whole project, a missing name is no contradiction.
		if strings.Contains(all, missing) == tc.complete {
			t.Errorf("%s, %s: %s", tc.root, tc.controller, all)
		}
	}
}

func TestNames(t *testing.T) {
	for want, got := range map[string]interface{ String() string }{
		"unspecified": UseUnspecified, "target": UseTarget, "context": UseContext,
		"Base": TagBase, "Alias": TagAlias, "Produced": TagProduced, "Consumed": TagConsumed,
		"Read/Write": AccessReadWrite, "Read Only": AccessReadOnly, "None": AccessNone,
		"yes": Yes, "no": No, "info": Info, "warning": Warning,
		"not given": NotGiven, "given": Given, "partial": Partial, "not understood": NotUnderstood,
	} {
		if got.String() != want {
			t.Errorf("%q, want %q", got.String(), want)
		}
	}
	for _, got := range []interface{ String() string }{Unknown, AccessUnknown, TagKind(9)} {
		if got.String() != "unknown" {
			t.Errorf("%q", got.String())
		}
	}
}
