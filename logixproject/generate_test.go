// SPDX-License-Identifier: MIT

package logixproject

import (
	"bytes"
	"go/ast"
	"go/build"
	"go/importer"
	goparser "go/parser"
	"go/token"
	"go/types"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/otfabric/go-ethernetip/l5x"
)

// checker type-checks generated code; it reads the packages of this module
// and of the standard library from source, once.
type checker struct {
	fset *token.FileSet
	imp  types.Importer
}

var newChecker = sync.OnceValue(func() *checker {
	build.Default.CgoEnabled = false // no C compiler for the test's platform
	c := &checker{fset: token.NewFileSet()}
	c.imp = importer.ForCompiler(c.fset, "source", nil)
	return c
})

func (c *checker) check(t testing.TB, src []byte) *types.Scope {
	t.Helper()
	f, err := goparser.ParseFile(c.fset, "gen.go", src, goparser.ParseComments)
	if err != nil {
		t.Fatalf("%v\n%s", err, src)
	}
	pkg, err := (&types.Config{Importer: c.imp}).Check(f.Name.Name, c.fset, []*ast.File{f}, nil)
	if err != nil {
		t.Fatalf("%v\n%s", err, src)
	}
	return pkg.Scope()
}

func generate(t testing.TB, p *l5x.Project, tags ...string) []byte {
	t.Helper()
	src, err := GenerateGo(p, GenerateOptions{Package: "gen", Tags: tags})
	if err != nil {
		t.Fatal(err)
	}
	return src
}

// Every fixture gives code that compiles, the same each time.
func TestGenerateFixtures(t *testing.T) {
	c := newChecker()
	for _, name := range []string{"otfabric_demo_controller", "acd_controller_v34", "gologix_program_v35", "ra_logix_cicd_controller_v36"} {
		b, err := os.ReadFile("../testdata/l5x/" + name + ".L5X")
		if err != nil {
			t.Fatal(err)
		}
		p := parse(t, string(b))
		src := generate(t, p)
		scope := c.check(t, src)
		if v := scope.Lookup("Fingerprint").(*types.Const).Val().ExactString(); v != `"`+Fingerprint(p)+`"` {
			t.Errorf("%s: fingerprint %s", name, v)
		}
		if !bytes.Equal(src, generate(t, parse(t, string(b)))) {
			t.Errorf("%s: another output for the same file", name)
		}
	}
}

// The code follows from the declarations: what does not change the
// fingerprint, but for the case of names, does not change the code.
func TestGenerateDependsOnDeclarationsOnly(t *testing.T) {
	want := generate(t, parse(t, readDemo(t)))
	for name, change := range map[string][2]string{
		"value":       {`Value="1200"`, `Value="1300"`},
		"description": {`Demonstration controller`, `Other controller`},
		"controller":  {`Name="OTF_Demo" ProcessorType="1756-L85E"`, `Name="Other" ProcessorType="1756-L83E"`},
		"date":        {`ExportDate="Wed Dec 30`, `ExportDate="Thu Dec 31`},
	} {
		if !bytes.Equal(generate(t, parse(t, with(t, change[0], change[1]))), want) {
			t.Errorf("%s: other code", name)
		}
	}
	a, b := typeOf("A", memberOf("X", "B", "")), typeOf("B", memberOf("X", "DINT", ""))
	x, y := tagOf("X", "A", ""), tagOf("Y_1", "B", "")
	one := generate(t, project(t, "<DataTypes>"+a+b+"</DataTypes><Tags>"+x+y+"</Tags>"))
	two := generate(t, project(t, "<DataTypes>"+b+a+"</DataTypes><Tags>"+y+x+"</Tags>"))
	if !bytes.Equal(one, two) {
		t.Errorf("the order of the file counts:\n%s\n%s", one, two)
	}
}

// binding returns what the code has for a tag: "write int32", "read int32" or
// "none: reason".
func binding(t testing.TB, src []byte, tag string) string {
	t.Helper()
	q := regexp.QuoteMeta(tag)
	m := regexp.MustCompile(`(?m)^(// It has no binding: (.*)\.\n)?const (\w+) = "` + q + `"$`).FindSubmatch(src)
	if m == nil {
		t.Fatalf("no constant for %s in\n%s", tag, src)
	}
	call := regexp.MustCompile(`return logix\.(Bind|BindReadOnly)\[(.*)\]\(ctx, c, ` + string(m[3]) + `\)`).FindSubmatch(src)
	switch {
	case call == nil:
		return "none: " + string(m[2])
	case m[1] != nil:
		t.Fatalf("%s has a binding and a reason for none", tag)
	case string(call[1]) == "Bind":
		return "write " + string(call[2])
	}
	return "read " + string(call[2])
}

func TestGenerateAccess(t *testing.T) {
	tag := func(name, typ, constant, access, more string) string {
		s := `<Tag Name="` + name + `" TagType="Base" DataType="` + typ + `" ` + more
		if constant != "" {
			s += ` Constant="` + constant + `"`
		}
		if access != "" {
			s += ` ExternalAccess="` + access + `"`
		}
		return s + `/>`
	}
	closed := func(name, access string) string {
		return typeOf(name, memberOf("A", "DINT", "")+`<Member Name="B" DataType="DINT"`+access+`/>`)
	}
	p := project(t, `<DataTypes>`+
		typeOf("Open", memberOf("A", "DINT", "")+memberOf("F", "BOOL", `Dimension="64"`))+
		closed("PartRO", ` ExternalAccess="Read Only"`)+closed("PartNone", ` ExternalAccess="None"`)+closed("PartOpen", "")+
		typeOf("Outer", memberOf("In", "PartRO", ""))+typeOf("Timed", memberOf("T", "TIMER", ""))+typeOf("Empty", "")+typeOf("Unseen", memberOf("ZZZZZZZZZZ1", "SINT", `Hidden="true"`))+
		typeOf("OddFlags", memberOf("F", "BOOL", `Dimension="33"`))+typeOf("Big", memberOf("A", "LINT", `Dimension="2000000"`)+memberOf("B", "LINT", `Dimension="2000000"`))+
		typeOf("Texts", memberOf("S", "STRING", ""))+typeOf("Nested", memberOf("O", "Open", "")+memberOf("T", "Texts", ""))+typeOf("Added", memberOf("__First", "DINT", "")+memberOf("B", "DINT", ""))+
		`<DataType Name="Short" Family="StringFamily" Class="User"><Members>`+memberOf("LEN", "DINT", "")+memberOf("DATA", "SINT", `Dimension="8"`)+`</Members></DataType>`+
		`</DataTypes><Tags>`+
		tag("RW", "DINT", "false", "Read/Write", "")+tag("RO", "DINT", "false", "Read Only", "")+tag("No", "DINT", "false", "None", "")+
		tag("Unsaid", "DINT", "false", "", "")+tag("Odd", "DINT", "false", "Sometimes", "")+
		tag("Const", "DINT", "true", "Read/Write", "")+tag("MayBeConst", "DINT", "", "Read/Write", "")+
		tag("SOpen", "Open", "false", "Read/Write", "")+tag("SRO", "PartRO", "false", "Read/Write", "")+tag("SNone", "PartNone", "false", "Read/Write", "")+
		tag("SUnsaid", "PartOpen", "false", "Read/Write", "")+tag("SOuter", "Outer", "false", "Read/Write", "")+tag("SArr", "Open", "false", "Read/Write", `Dimensions="4"`)+
		tag("SText", "Texts", "false", "Read/Write", "")+tag("SNested", "Nested", "false", "Read/Write", "")+tag("Text1", "STRING", "false", "Read/Write", "")+tag("SShort", "Short", "false", "Read/Write", "")+
		tag("SAdded", "Added", "false", "Read/Write", "")+tag("__own", "DINT", "false", "Read/Write", "")+aliasOf("AliasIn", "SNested.O", "Read/Write")+aliasOf("AliasText", "SNested", "Read/Write")+
		tag("Timer1", "TIMER", "false", "Read/Write", "")+tag("STimed", "Timed", "false", "Read/Write", "")+tag("SEmpty", "Empty", "false", "Read/Write", "")+tag("SUnseen", "Unseen", "false", "Read/Write", "")+
		tag("When", "LDT", "false", "Read/Write", "")+tag("Grid", "DINT", "false", "Read/Write", `Dimensions="2 3"`)+
		tag("Flags", "BOOL", "false", "Read/Write", `Dimensions="64"`)+tag("Flags3", "BOOL", "false", "Read/Write", `Dimensions="3"`)+tag("SOdd", "OddFlags", "false", "Read/Write", "")+
		tag("Huge", "DINT", "false", "Read/Write", `Dimensions="2147483647"`)+tag("SBig", "Big", "false", "Read/Write", "")+
		strings.Replace(tag("Prod", "DINT", "false", "Read/Write", ""), "Base", "Produced", 1)+strings.Replace(tag("Cons", "DINT", "false", "Read/Write", ""), "Base", "Consumed", 1)+
		aliasOf("AliasRW", "RW", "Read/Write")+aliasOf("AliasNone", "No", "Read/Write")+aliasOf("AliasMember", "SOpen.A", "Read/Write")+
		aliasOf("AliasBit", "RW.3", "Read/Write")+aliasOf("AliasFlag", "Flags[2]", "Read/Write")+aliasOf("AliasModule", "Local:1:I.Data", "Read/Write")+
		`</Tags><Programs><Program Name="Main"><Tags>`+
		tag("Own", "DINT", "false", "Read/Write", "")+tag("Local1", "DINT", "false", "Read/Write", `Usage="Local"`)+tag("In", "DINT", "false", "Read/Write", `Usage="Input"`)+
		tag("Ref", "DINT", "false", "Read/Write", `Usage="InOut"`)+tag("Pub", "DINT", "false", "Read/Write", `Usage="Public"`)+tag("Later", "DINT", "false", "Read/Write", `Usage="Shared"`)+
		strings.Replace(aliasOf("OutAlias", "Own", "Read/Write"), "<Tag ", `<Tag Usage="Output" `, 1)+aliasOf("ToRef", "Ref", "Read/Write")+aliasOf("ToIn", "In", "Read/Write")+
		`</Tags></Program></Programs>`)
	src := generate(t, p)
	newChecker().check(t, src)
	const (
		hidden    = "none: it, or a member of it, has no external access"
		unsaid    = "none: the project does not tell the external access of all of it"
		parameter = "none: how a controller shows a parameter of a program is not documented"
		bit       = "none: it is a bit of another value"
		whole     = ", and is then not accessed as a whole but by its atomic members (1756-PM020H)"
	)
	for name, want := range map[string]string{
		"RW": "write int32", "RO": "read int32", "No": hidden, "Unsaid": unsaid, "Odd": unsaid, "Const": "read int32", "MayBeConst": "read int32",
		"SOpen": "write Open", "SRO": "read PartRO", "SNone": hidden, "SUnsaid": unsaid, "SOuter": "read Outer", "SArr": "write [4]Open",
		"SText": "none: SText has the type STRING in it" + whole, "SNested": "none: SNested has the type STRING in it" + whole, "Text1": "write string", "SShort": "write Short",
		"SAdded": "none: SAdded has the type Added in it" + whole, "__own": "none: a name that starts with __ is one of the controller itself",
		"AliasIn": "read Open", "AliasText": "none: AliasText has the type STRING in it" + whole,
		"Timer1": `none: the project does not describe the type "TIMER"`,
		"STimed": `none: the type Timed has none: its member T: the project does not describe the type "TIMER"`,
		"SEmpty": "none: the type Empty has none: it has no visible member", "SUnseen": "none: the type Unseen has none: it has no visible member", "When": "none: the type LDT has no Go type",
		"Grid": "none: an array of 2 dimensions has no Go type", "Flags": "write [64]bool", "Flags3": "none: a BOOL array of 3 is not a multiple of 32",
		"SOdd": "none: the type OddFlags has none: its member F: a BOOL array of 33 is not a multiple of 32",
		"Huge": "none: more than 16777216 octets", "SBig": "none: the type Big has none: its member B: more than 16777216 octets",
		"Prod": "write int32", "Cons": "read int32",
		"AliasRW": "read int32", "AliasNone": hidden, "AliasMember": "read int32", "AliasBit": bit, "AliasFlag": bit,
		"AliasModule":      "none: the project does not describe what it stands for",
		"Program:Main.Own": "write int32", "Program:Main.Local1": "write int32", "Program:Main.In": parameter, "Program:Main.Ref": parameter, "Program:Main.Pub": parameter,
		"Program:Main.Later": parameter, "Program:Main.OutAlias": parameter, "Program:Main.ToRef": parameter, "Program:Main.ToIn": parameter,
	} {
		if got := binding(t, src, name); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
	// The reason for a binding that cannot write is the right one.
	for name, want := range map[string]string{
		"RO": "its external access is Read Only", "Const": "it is a constant", "MayBeConst": "the project does not tell whether it is a constant",
		"SRO": "a member of it is Read Only", "Cons": "it is a consumed tag, which its producer writes", "AliasRW": "a controller does not tell what an alias stands for",
	} {
		if !bytes.Contains(src, []byte("// Bind"+name+" binds Tag"+name+" with the checks of logix.Bind. It cannot write:\n// "+want+".\n")) {
			t.Errorf("%s: not said to be read only because %s", name, want)
		}
	}
	// No way around the checks of a binding is generated.
	for _, no := range []string{"Without", "ByMember", "unsafe", "Offset"} {
		if bytes.Contains(src, []byte(no)) {
			t.Errorf("the code has %s", no)
		}
	}
}

func TestGenerateSelection(t *testing.T) {
	p := parse(t, readDemo(t))
	src := generate(t, p, "pump.speed", "Pump.Limit", "Program:MAIN.step", "PumpSpeed", "PUMP.Speed", "Totals[1]", "Pump.Running", "Pump.Hours", "LineSpeed.3")
	scope := newChecker().check(t, src)
	want := []string{
		"BindMain_step", "BindPumpSpeed", "BindPump_Hours", "BindPump_Running", "BindPump_speed", "BindTotals_1", "Fingerprint", "Limits",
		"TagLineSpeed_3", "TagMain_step", "TagPumpSpeed", "TagPump_Hours", "TagPump_Limit", "TagPump_Running", "TagPump_speed", "TagTotals_1",
	}
	want[0], want[9] = "BindMain_Step", "TagMain_Step" // the name of the tag is as in the project
	if got := scope.Names(); !slices.Equal(got, want) {
		t.Errorf("%v", got)
	}
	for name, want := range map[string]string{
		"Pump.speed": "write int32", "Pump.Limit": "none: Pump has the type STRING in it, and is then not accessed as a whole but by its atomic members (1756-PM020H)", "PumpSpeed": "read int32", "Program:Main.Step": "write int32",
		"Totals[1]": "write int32", "Pump.Running": "write bool", "Pump.Hours": "read [4]int16", "LineSpeed.3": "none: it is a bit of another value",
	} {
		if got := binding(t, src, name); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
	print, err := FingerprintSelection(p, []string{"Program:MAIN.step"})
	if err != nil || !bytes.Contains(generate(t, p, "Program:MAIN.step"), []byte(print)) {
		t.Errorf("the fingerprint of the selection %s, %v", print, err)
	}
	if one, two := generate(t, p, "Pump", "Totals"), generate(t, p, "Totals", "Pump"); !bytes.Equal(one, two) {
		t.Error("the order of the selection counts")
	}
	// Nothing to bind, nothing to import.
	if src := generate(t, p, "Secret"); bytes.Contains(src, []byte("import")) {
		t.Errorf("%s", src)
	} else {
		newChecker().check(t, src)
	}
}

// Names that are one Go identifier get two, the same whatever is selected
// among the types.
func TestGenerateNames(t *testing.T) {
	p := project(t, `<DataTypes>`+typeOf("fingerprint", memberOf("_a", "DINT", "")+memberOf("X_a", "DINT", "")+memberOf("type", "DINT", ""))+typeOf("TagRun", memberOf("A", "DINT", ""))+`</DataTypes><Tags>`+
		tagOf("run", "TagRun", "")+tagOf("_Run", "fingerprint", "")+tagOf("XRun", "DINT", "")+tagOf("X_Run", "DINT", "")+tagOf("A_B", "INT", "")+`</Tags><Programs><Program Name="A"><Tags>`+
		tagOf("B", "DINT", "")+`</Tags></Program></Programs>`)
	src := generate(t, p)
	scope := newChecker().check(t, src)
	want := []string{
		"BindA_B", "BindA_B_2", "BindRun", "BindXRun", "BindX_Run", "BindX_Run_2", "Fingerprint", "Fingerprint_2",
		"TagA_B", "TagA_B_2", "TagRun", "TagRun_2", "TagXRun", "TagX_Run", "TagX_Run_2",
	}
	if got := scope.Names(); !slices.Equal(got, want) {
		t.Errorf("%v", got)
	}
	for _, line := range []string{`"_a"`, `"X_a"`, `"type"`} {
		if !bytes.Contains(src, []byte("`logix:"+line+"`")) {
			t.Errorf("no member %s in\n%s", line, src)
		}
	}
}

// Text of a file or a caller stays in its comment.
func TestGenerateHostileText(t *testing.T) {
	p := project(t, `<Tags>`+tagOf("A", "X&#10;var Evil = 1 //", "")+aliasOf("B", "C&#10;var Evil = 1 //", "Read/Write")+`</Tags>`)
	src, err := GenerateGo(p, GenerateOptions{Source: "a\nvar Evil = 1 //\u2028", License: "MIT\nvar Evil = 1"})
	if err != nil {
		t.Fatal(err)
	}
	if got := newChecker().check(t, src).Names(); !slices.Equal(got, []string{"Fingerprint", "TagA", "TagB"}) {
		t.Errorf("%v in\n%s", got, src)
	}
	if !bytes.Contains(src, []byte("\npackage project\n")) || !bytes.HasPrefix(src, []byte("// Code generated by ")) {
		t.Errorf("%s", src)
	}
	if !bytes.Contains(generate(t, parse(t, with(t, ` ContainsContext="false"`, ``))), []byte("// The file is a part of a project.")) {
		t.Error("the code does not say that the file is a part")
	}
}

func TestGenerateErrors(t *testing.T) {
	p := parse(t, readDemo(t))
	for _, name := range []string{"a b", "type", "_", "1", "a;b"} {
		if _, err := GenerateGo(p, GenerateOptions{Package: name}); err == nil {
			t.Errorf("package name %q", name)
		}
	}
	if _, err := GenerateGo(p, GenerateOptions{Tags: []string{"Pump", "Nothing"}}); err == nil {
		t.Error("a tag that is not there")
	}
}
