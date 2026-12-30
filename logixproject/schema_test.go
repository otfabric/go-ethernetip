// SPDX-License-Identifier: MIT

package logixproject

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/otfabric/go-ethernetip/l5x"
)

const demo = "../testdata/l5x/otfabric_demo_controller.L5X"

func readDemo(t testing.TB) string {
	t.Helper()
	b, err := os.ReadFile(demo)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func parse(t testing.TB, s string) *l5x.Project {
	t.Helper()
	p, err := l5x.Parse(strings.NewReader(s))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// with replaces the first a, which has to be there, in the demo project.
func with(t testing.TB, a, b string) string {
	t.Helper()
	s := readDemo(t)
	if !strings.Contains(s, a) {
		t.Fatalf("the demo project has no %s", a)
	}
	return strings.Replace(s, a, b, 1)
}

const (
	fileStart = `<RSLogix5000Content SchemaRevision="1.0" SoftwareRevision="35.00" TargetType="Controller" ContainsContext="false"><Controller Use="Target" Name="C">`
	fileEnd   = `</Controller></RSLogix5000Content>`
)

func project(t testing.TB, content string) *l5x.Project { return parse(t, fileStart+content+fileEnd) }

func tagOf(name, typ, more string) string {
	return `<Tag Name="` + name + `" TagType="Base" DataType="` + typ + `" Constant="false" ExternalAccess="Read/Write" ` + more + `/>`
}

func aliasOf(name, to, access string) string {
	return `<Tag Name="` + name + `" TagType="Alias" AliasFor="` + to + `" ExternalAccess="` + access + `"/>`
}

func typeOf(name, members string) string {
	return `<DataType Name="` + name + `" Family="NoFamily" Class="User"><Members>` + members + `</Members></DataType>`
}

func memberOf(name, typ, more string) string {
	return `<Member Name="` + name + `" DataType="` + typ + `" ExternalAccess="Read/Write" ` + more + `/>`
}

func schemaText(t testing.TB, p *l5x.Project) string {
	t.Helper()
	var b bytes.Buffer
	if err := WriteSchema(&b, p); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// The vectors of version 1. A change of one of them is a new SchemaVersion:
// a fingerprint that someone has kept must not change its meaning.
func TestFingerprintVectors(t *testing.T) {
	if SchemaVersion != 1 {
		t.Fatal("a new version needs vectors of its own")
	}
	for name, want := range map[string]string{
		"otfabric_demo_controller.L5X":     "l5x1:154d1934c5a6d94a3faec83cfdbd129d9aa168456f65d054f9035d21c0dc679e",
		"acd_controller_v34.L5X":           "l5x1:c823c1a79c8743f502fa0da233c3ba330e4b4b85f96ab033ec5302ad25cc8fe0",
		"gologix_program_v35.L5X":          "l5x1:a9932cda8e0014c097ea137e6dc4bd3a56d4862baceea939050da0d2c69d470e",
		"ra_logix_cicd_controller_v36.L5X": "l5x1:b1128d2453469f9a353750c0ac3fe747f753395fc0a25f09115bcf53b64da9b3",
	} {
		b, err := os.ReadFile("../testdata/l5x/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if got := Fingerprint(parse(t, string(b))); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
	if got, want := Fingerprint(project(t, "")), "l5x1:34c87dde163eb7640aaf92290a2af03df796396329fc747371bff316cd6fddff"; got != want {
		t.Errorf("empty project: %s, want %s", got, want)
	}
	p := parse(t, readDemo(t))
	for _, v := range []struct {
		p    *l5x.Project
		tag  string
		want string
	}{
		{p, "Setpoint", "l5x1:3bacfa312481854af8b3bfc8fc5cba631fd2d67b53783a32139e466dd6c50e38"},
		{p, "Program:Main.Speed", "l5x1:68a949bc2dee5579d176944f21bb28b68bc5b9cc90b442a143a40cda8fa24f20"},
		{project(t, `<Tags>`+aliasOf("A", "S", "Read/Write")+`</Tags>`), "A", "l5x1:f09a8d7e110c5c5f038b9c0b504fbcb99d753f67d855a4cfcb665d78c583c4c3"},
		{project(t, `<Tags>`+aliasOf("A", "S", "Read/Write")+safetyTag+`</Tags>`), "A", "l5x1:0693e2dae311e70765be4446f767e167c5e9f0d61d8d990ec6ec953faec3c6bc"},
	} {
		if got, err := FingerprintSelection(v.p, []string{v.tag}); err != nil || got != v.want {
			t.Errorf("selection of %s: %s, %v, want %s", v.tag, got, err, v.want)
		}
	}
	want, err := os.ReadFile("testdata/demo.schema")
	if err != nil {
		t.Fatal(err)
	}
	if got := schemaText(t, parse(t, readDemo(t))); got != string(want) {
		t.Errorf("the text of the demo project:\n%s", got)
	}
}

// Each of these changes a declaration, and with it the fingerprint.
func TestFingerprintChanges(t *testing.T) {
	seen := map[string]string{Fingerprint(parse(t, readDemo(t))): "the demo project"}
	for name, change := range map[string][2]string{
		"part":                      {`ContainsContext="false"`, `ContainsContext="true"`},
		"name of a type":            {`<DataType Name="Limits"`, `<DataType Name="Limit5"`},
		"string family":             {`Name="Limits" Family="NoFamily"`, `Name="Limits" Family="StringFamily"`},
		"family not told":           {`Name="Limits" Family="NoFamily"`, `Name="Limits"`},
		"class":                     {`Name="Limits" Family="NoFamily" Class="User"`, `Name="Limits" Family="NoFamily" Class="IO"`},
		"name of a member":          {`<Member Name="Low"`, `<Member Name="Lowest"`},
		"type of a member":          {`<Member Name="Low" DataType="REAL"`, `<Member Name="Low" DataType="DINT"`},
		"dimension of a member":     {`<Member Name="Low" DataType="REAL" Dimension="0"`, `<Member Name="Low" DataType="REAL" Dimension="2"`},
		"access of a member":        {`Radix="Float" Hidden="false" ExternalAccess="Read/Write"`, `Radix="Float" Hidden="false" ExternalAccess="Read Only"`},
		"access of a member, none":  {`Radix="Float" Hidden="false" ExternalAccess="Read/Write"`, `Radix="Float" Hidden="false" ExternalAccess="None"`},
		"access of a member absent": {`Radix="Float" Hidden="false" ExternalAccess="Read/Write"`, `Radix="Float" Hidden="false"`},
		"hidden member":             {`<Member Name="Low" DataType="REAL" Dimension="0" Radix="Float" Hidden="false"`, `<Member Name="Low" DataType="REAL" Dimension="0" Radix="Float" Hidden="true"`},
		"bit":                       {`BitNumber="1"`, `BitNumber="2"`},
		"host":                      {`<Member Name="Current"`, `<Member Name="Other" DataType="SINT" Hidden="true" ExternalAccess="Read/Write"/><Member Name="Current"`},
		"name of a tag":             {`<Tag Name="Setpoint"`, `<Tag Name="Setpoint2"`},
		"type of a tag":             {`<Tag Name="Setpoint" TagType="Base" DataType="REAL"`, `<Tag Name="Setpoint" TagType="Base" DataType="LREAL"`},
		"dimensions":                {`Dimensions="3" Radix`, `Dimensions="4" Radix`},
		"more dimensions":           {`Dimensions="3" Radix`, `Dimensions="3 1" Radix`},
		"kind":                      {`<Tag Name="Setpoint" TagType="Base"`, `<Tag Name="Setpoint" TagType="Produced"`},
		"kind, consumed":            {`<Tag Name="Setpoint" TagType="Base"`, `<Tag Name="Setpoint" TagType="Consumed"`},
		"constant":                  {`Constant="true"`, `Constant="false"`},
		"constant absent":           {` Constant="true"`, ``},
		"access of a tag":           {`Constant="true" ExternalAccess="Read/Write"`, `Constant="true" ExternalAccess="Read Only"`},
		"usage":                     {`<Tag Name="Step"`, `<Tag Usage="Input" Name="Step"`},
		"another usage":             {`<Tag Name="Step"`, `<Tag Usage="InOut" Name="Step"`},
		"target of an alias":        {`AliasFor="Totals[0]"`, `AliasFor="Totals[1]"`},
		"target not described":      {`AliasFor="Totals[0]"`, `AliasFor="Local:1:I.Data"`},
		"target of the same store":  {`AliasFor="Pump.Faulted"`, `AliasFor="PumpSpeed.0"`},
		"alias of an alias":         {`AliasFor="Pump.Speed" ExternalAccess="Read Only"`, `AliasFor="PumpSpeed" ExternalAccess="Read Only"`},
		"name of a program":         {`<Program Name="Main"`, `<Program Name="Main2"`},
		"safety tag":                {`<Tag Name="Setpoint"`, `<Tag Class="Safety" Name="Setpoint"`},
		"type without tags":         {`</DataTypes>`, typeOf("Extra", "") + `</DataTypes>`},
		"program without tags":      {`</Programs>`, `<Program Name="Empty"/></Programs>`},
		"safety program":            {`</Programs>`, `<Program Name="Empty" Class="Safety"/></Programs>`},
		"type not described":        {`<Tag Name="Setpoint" TagType="Base" DataType="REAL"`, `<Tag Name="Setpoint" TagType="Base" DataType="TIMER"`},
	} {
		got := Fingerprint(parse(t, with(t, change[0], change[1])))
		if other, ok := seen[got]; ok {
			t.Errorf("%s: the fingerprint is that of %s", name, other)
		}
		seen[got] = name
	}
	// A file that does not say that it is whole is a part, like one that says so.
	if got := Fingerprint(parse(t, with(t, ` ContainsContext="false"`, ``))); seen[got] != "part" {
		t.Errorf("completeness not told: the fingerprint is that of %q", seen[got])
	}
	order := readDemo(t)
	i, j := strings.Index(order, `<Member Name="Low"`), strings.Index(order, `<Member Name="High"`)
	low, high := order[i:j], order[j:j+strings.Index(order[j:], "</Members>")]
	if got := Fingerprint(parse(t, strings.Replace(order, low+high, high+low, 1))); seen[got] != "" {
		t.Errorf("order of members: the fingerprint is that of %s", seen[got])
	}
}

// None of these is a declaration.
func TestFingerprintKeeps(t *testing.T) {
	want := Fingerprint(parse(t, readDemo(t)))
	for name, change := range map[string][2]string{
		"value":               {`Value="1200"`, `Value="1300"`},
		"no value":            {`<DataValue DataType="DINT" Radix="Decimal" Value="1200"/>`, ``},
		"value not read":      {`Value="1200"`, `Value="much"`},
		"description":         {`Demonstration controller`, `Other controller`},
		"radix of a tag":      {`DataType="DINT" Radix="Decimal" Constant="true"`, `DataType="DINT" Radix="Hex" Constant="true"`},
		"radix of a member":   {`Radix="Float" Hidden`, `Radix="Exponential" Hidden`},
		"date of the export":  {`ExportDate="Wed Dec 30`, `ExportDate="Thu Dec 31`},
		"date of a change":    {`LastModifiedDate="Wed Dec 30`, `LastModifiedDate="Thu Dec 31`},
		"software revision":   {`SoftwareRevision="35.00"`, `SoftwareRevision="36.00"`},
		"controller":          {`Name="OTF_Demo" ProcessorType="1756-L85E" MajorRev="35"`, `Name="Other" ProcessorType="1756-L83E" MajorRev="36"`},
		"case of a type":      {`<DataType Name="Limits"`, `<DataType Name="LIMITS"`},
		"case of a member":    {`<Member Name="Low"`, `<Member Name="LOW"`},
		"case of a tag":       {`<Tag Name="Setpoint"`, `<Tag Name="SETPOINT"`},
		"case of a program":   {`<Program Name="Main"`, `<Program Name="MAIN"`},
		"case of a target":    {`AliasFor="Pump.Faulted"`, `AliasFor="PUMP.faulted"`},
		"case of a data type": {`<Tag Name="Setpoint" TagType="Base" DataType="REAL"`, `<Tag Name="Setpoint" TagType="Base" DataType="real"`},
		"routine":             {`</Programs>`, `</Programs><Tasks/>`},
		"white space":         {`<Programs>`, "\r\n\r\n<Programs>"},
	} {
		s := with(t, change[0], change[1])
		if got := Fingerprint(parse(t, s)); got != want {
			t.Errorf("%s: another fingerprint", name)
		}
	}
	if Fingerprint(project(t, "<Tags>"+tagOf("A", "DINT", "")+tagOf("B", "INT", "")+"</Tags>")) !=
		Fingerprint(project(t, "<Tags>"+tagOf("B", "INT", "")+tagOf("A", "DINT", "")+"</Tags>")) {
		t.Error("the order of tags counts")
	}
	a, b := typeOf("A", memberOf("X", "B", "")), typeOf("B", memberOf("X", "DINT", ""))
	pa, pb := `<Program Name="A">`, `<Program Name="B"/>`
	pa += "<Tags>" + tagOf("T", "DINT", "") + "</Tags></Program>"
	if Fingerprint(project(t, "<DataTypes>"+a+b+"</DataTypes><Programs>"+pa+pb+"</Programs>")) !=
		Fingerprint(project(t, "<Programs>"+pb+pa+"</Programs><DataTypes>"+b+a+"</DataTypes>")) {
		t.Error("the order of types and programs counts")
	}
}

// Text in a name cannot be taken for the structure of the canonical text.
func TestSchemaQuotes(t *testing.T) {
	p := project(t, `<Tags>`+tagOf("A", "X&#9;&#10;tag&quot;é", "")+`</Tags>`)
	want := "otfabric-l5x-schema\t1\tcomplete\tall\nundescribed\t" + `"x\t\ntag\"\u00e9"` + "\tunknown\ntag\t\"a\"\tbase\t\"\"\t" + `"x\t\ntag\"\u00e9"` + "\t-\tread-write\tno\n"
	if got := schemaText(t, p); got != want {
		t.Errorf("%q\n%q", got, want)
	}
}

// A type that the file does not describe is written with what is known of it.
func TestSchemaUndescribed(t *testing.T) {
	p := project(t, `<AddOnInstructionDefinitions><AddOnInstructionDefinition Name="Mix"/></AddOnInstructionDefinitions><Tags>`+
		tagOf("A", "Mix", "")+tagOf("B", "AB:1756_DI:I:0", "")+tagOf("C", "TIMER", "")+`</Tags>`)
	want := "undescribed\t\"ab:1756_di:i:0\"\tmodule\nundescribed\t\"mix\"\tinstruction\nundescribed\t\"timer\"\tunknown\n"
	if got := schemaText(t, p); !strings.Contains(got, want) {
		t.Errorf("%s", got)
	}
}

func TestSelection(t *testing.T) {
	content := `<DataTypes>` + typeOf("Inner", memberOf("X", "DINT", "")) + typeOf("Outer", memberOf("I", "Inner", "")+memberOf("T", "TIMER", "")) + typeOf("Other", "") + `</DataTypes>` +
		`<Tags>` + tagOf("O", "Outer", "") + tagOf("N", "DINT", "") + aliasOf("A", "B.I", "Read/Write") + aliasOf("B", "O", "Read Only") +
		aliasOf("In", "Local:1:I.Data", "Read/Write") + aliasOf("Via", "In.3", "Read/Write") + `</Tags>` +
		`<Programs><Program Name="Main"><Tags>` + tagOf("N", "INT", "") + aliasOf("P", "A.X", "Read/Write") + aliasOf("Q", "S", "Read/Write") + tagOf("S", "DINT", `Class="Safety"`) + `</Tags></Program></Programs>`
	// A safety tag of a program hides the tag of the controller.
	content = strings.Replace(content, `<Tags>`, `<Tags>`+tagOf("S", "DINT", ""), 1)
	p := project(t, content)
	for _, tc := range []struct {
		tags []string
		want string
	}{
		{[]string{"N"}, "selected\t\"n\"\ntag\t\"n\"\tbase\t\"\"\t\"dint\"\t-\tread-write\tno\n"},
		{[]string{"Program:Main.N", "program:main.n.3"}, "selected\t\"program:main.n\"\nselected\t\"program:main.n.3\"\nprogram\t\"main\"\ntag\t\"n\"\tbase\t\"\"\t\"int\"\t-\tread-write\tno\n"},
		{[]string{"Program:MAIN.P"}, "selected\t\"program:main.p\"\n" +
			"type\t\"inner\"\t\"NoFamily\"\t\"User\"\nmember\t\"x\"\t\"dint\"\t0\tread-write\tvisible\t-\n" +
			"type\t\"outer\"\t\"NoFamily\"\t\"User\"\nmember\t\"i\"\t\"inner\"\t0\tread-write\tvisible\t-\nmember\t\"t\"\t\"timer\"\t0\tread-write\tvisible\t-\n" +
			"undescribed\t\"timer\"\tunknown\n" +
			"tag\t\"a\"\talias\t\"\"\t\"\"\t-\tread-write\tunknown\t\"b.i\"\tstorage\t\"o.i\"\n" +
			"tag\t\"b\"\talias\t\"\"\t\"\"\t-\tread-only\tunknown\t\"o\"\tstorage\t\"o\"\n" +
			"tag\t\"o\"\tbase\t\"\"\t\"outer\"\t-\tread-write\tno\n" +
			"program\t\"main\"\ntag\t\"p\"\talias\t\"\"\t\"\"\t-\tread-write\tunknown\t\"a.x\"\tstorage\t\"o.i.x\"\n"},
		{[]string{"Via"}, "selected\t\"via\"\ntag\t\"in\"\talias\t\"\"\t\"\"\t-\tread-write\tunknown\t\"local:1:i.data\"\tunresolved\n" +
			"tag\t\"via\"\talias\t\"\"\t\"\"\t-\tread-write\tunknown\t\"in.3\"\tunresolved\n"},
		{[]string{"Program:Main.Q"}, "selected\t\"program:main.q\"\nprogram\t\"main\"\ntag\t\"q\"\talias\t\"\"\t\"\"\t-\tread-write\tunknown\t\"s\"\tunresolved\nexcluded\t\"program:main.s\"\n"},
	} {
		var b bytes.Buffer
		if err := WriteSelection(&b, p, tc.tags); err != nil {
			t.Errorf("%v: %v", tc.tags, err)
			continue
		}
		if want := "otfabric-l5x-schema\t1\tcomplete\tselection\n" + tc.want; b.String() != want {
			t.Errorf("%v:\n%s\nwant\n%s", tc.tags, b.String(), want)
		}
	}
	for name, want := range map[string]error{
		"X": l5x.ErrNotFound, "Program:Main.O": l5x.ErrNotFound, "Program:None.N": l5x.ErrNotFound, "N.40": l5x.ErrNotFound, "N[1]": l5x.ErrNotFound,
		"A.Nothing": l5x.ErrNotFound, "Program:Main.S": l5x.ErrUnresolved, "Local:1:I": l5x.ErrUnresolved, "Program:Main": l5x.ErrNotFound, "": l5x.ErrNotFound,
		// A part that cannot be checked is not taken, whatever is written there.
		"O.T.PRE": l5x.ErrUnresolved, "In.3": l5x.ErrUnresolved, "In.a b": l5x.ErrUnresolved, "O.T.x\nvar Evil = 1 //": l5x.ErrUnresolved, "Via[": l5x.ErrUnresolved,
		"Program:.N": l5x.ErrNotFound, "O.": l5x.ErrNotFound, "O.I.X ": l5x.ErrNotFound, "O.I..X": l5x.ErrNotFound, " N": l5x.ErrNotFound, "N.3.0": l5x.ErrNotFound, "N.3x": l5x.ErrNotFound,
	} {
		if _, err := FingerprintSelection(p, []string{"N", name}); !errors.Is(err, want) {
			t.Errorf("%q: %v, want %v", name, err, want)
		}
	}
	for _, name := range []string{"O.T", "In", "Via", "O.I.X"} {
		if _, err := FingerprintSelection(p, []string{name}); err != nil {
			t.Errorf("%q: %v", name, err)
		}
	}
	if _, err := FingerprintSelection(p, nil); !errors.Is(err, ErrNoSelection) {
		t.Errorf("nothing selected: %v", err)
	}
	// What is not selected does not count; the order of the names neither.
	one, _ := FingerprintSelection(p, []string{"N", "B", "n"})
	two, _ := FingerprintSelection(project(t, strings.Replace(content, typeOf("Other", ""), "", 1)), []string{"b", "N"})
	if one != two || one == Fingerprint(p) {
		t.Errorf("%s, %s", one, two)
	}
	// An alias on the way with less access does.
	three, _ := FingerprintSelection(project(t, strings.Replace(content, `AliasFor="O" ExternalAccess="Read Only"`, `AliasFor="O" ExternalAccess="Read/Write"`, 1)), []string{"Program:Main.P"})
	four, _ := FingerprintSelection(p, []string{"Program:Main.P"})
	if three == four {
		t.Error("the access of an alias on the way does not count")
	}
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, os.ErrClosed }

func TestSchemaWriteError(t *testing.T) {
	p := parse(t, readDemo(t))
	if err := WriteSchema(brokenWriter{}, p); !errors.Is(err, os.ErrClosed) {
		t.Errorf("%v", err)
	}
	if err := WriteSelection(brokenWriter{}, p, []string{"Pump"}); !errors.Is(err, os.ErrClosed) {
		t.Errorf("%v", err)
	}
}
