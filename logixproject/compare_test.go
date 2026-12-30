// SPDX-License-Identifier: MIT

package logixproject

import (
	"fmt"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/otfabric/go-ethernetip/l5x"
)

// reasons lists the reasons of a report, "tag Pump incompatible access".
func reasons(r *Report) []string {
	var out []string
	for _, d := range r.Declarations {
		for _, x := range d.Reasons {
			out = append(out, fmt.Sprintf("%s %s %s %s", d.Kind, d.Name, x.Outcome, x.Code))
		}
	}
	return out
}

func outcomeOf(t testing.TB, r *Report, kind DeclarationKind, name string) Outcome {
	t.Helper()
	d, ok := r.Declaration(kind, name)
	if !ok {
		t.Fatalf("no %s %s in the report", kind, name)
	}
	return d.Outcome
}

// A project agrees with itself, but for what it does not tell.
func TestCompareWithItself(t *testing.T) {
	for name, want := range map[string]struct {
		outcome Outcome
		codes   []string
	}{
		"otfabric_demo_controller.L5X":     {Compatible, nil},
		"ra_logix_cicd_controller_v36.L5X": {Compatible, nil},
		"acd_controller_v34.L5X":           {Indeterminate, []string{CodeNotDescribed, CodeAlias}},
		"gologix_program_v35.L5X":          {Indeterminate, []string{CodeNotDescribed, CodeConstant}},
	} {
		b, err := os.ReadFile("../testdata/l5x/" + name)
		if err != nil {
			t.Fatal(err)
		}
		p, again := parse(t, string(b)), parse(t, string(b))
		r := Compare(p, again)
		if r.Outcome != want.outcome || len(r.Additional) != 0 || len(r.Declarations) == 0 {
			t.Errorf("%s: %s, additional %v, %v", name, r.Outcome, r.Additional, reasons(r))
		}
		if got := r.OutcomeAccepting(want.codes...); got != Compatible {
			t.Errorf("%s: %s when %v is accepted: %v", name, got, want.codes, reasons(r))
		}
	}
}

func additions(r *Report) []string {
	var out []string
	for _, x := range r.Additional {
		out = append(out, string(x.Kind)+" "+x.Name)
	}
	return out
}

// A type and a tag of one name are two additions.
func TestAdditionsWithOneName(t *testing.T) {
	r := Compare(project(t, ""), project(t, `<DataTypes>`+typeOf("Motor", "")+`</DataTypes><Tags>`+tagOf("motor", "DINT", "")+`</Tags>`))
	if want := []string{"tag motor", "type Motor"}; !reflect.DeepEqual(additions(r), want) {
		t.Errorf("%v", additions(r))
	}
}

// Each change of the demo project has exactly these reasons, seen from the
// project as it was.
func TestCompareChanges(t *testing.T) {
	const memberLow = `<Member Name="Low" DataType="REAL" Dimension="0" Radix="Float" Hidden="false" ExternalAccess="Read/Write"`
	base := parse(t, readDemo(t))
	for name, tc := range map[string]struct {
		from, to   string
		want       []string
		additional []string
		outcome    Outcome
	}{
		"nothing":               {"", "", nil, nil, Compatible},
		"value and description": {`Value="1200"`, `Value="1"`, nil, nil, Compatible},
		"another tag":           {`</Tags>`, tagOf("New", "DINT", "") + `</Tags>`, nil, []string{"tag New"}, Compatible},
		"another type":          {`</DataTypes>`, typeOf("New", "") + `</DataTypes>`, nil, []string{"type New"}, Compatible},
		"another program":       {`</Programs>`, `<Program Name="New"><Tags>` + tagOf("T", "DINT", "") + `</Tags></Program></Programs>`, nil, []string{"program Program:New", "tag Program:New.T"}, Compatible},
		"a part":                {`ContainsContext="false"`, `ContainsContext="true"`, nil, nil, Compatible},
		"tag gone":              {`<Tag Name="MaxSpeed"`, `<Tag Name="MinSpeed"`, []string{"tag MaxSpeed incompatible missing"}, []string{"tag MinSpeed"}, Incompatible},
		"tag is safety now":     {`<Tag Name="MaxSpeed"`, `<Tag Class="Safety" Name="MaxSpeed"`, []string{"tag MaxSpeed indeterminate excluded"}, nil, Indeterminate},
		"program gone": {`<Program Name="Main"`, `<Program Name="Other"`, []string{
			"program Program:Main incompatible missing", "tag Program:Main.LineSpeed incompatible missing", "tag Program:Main.Step incompatible missing",
			"tag Program:Main.Hidden incompatible missing", "tag Program:Main.Speed incompatible missing",
		}, []string{"program Program:Other", "tag Program:Other.Hidden", "tag Program:Other.LineSpeed", "tag Program:Other.Speed", "tag Program:Other.Step"}, Incompatible},
		"type of a tag":     {`<Tag Name="MaxSpeed" TagType="Base" DataType="DINT"`, `<Tag Name="MaxSpeed" TagType="Base" DataType="REAL"`, []string{"tag MaxSpeed incompatible type"}, nil, Incompatible},
		"dimensions":        {`Dimensions="3" Radix`, `Dimensions="4" Radix`, []string{"tag Totals incompatible dimensions"}, nil, Incompatible},
		"kind":              {`<Tag Name="MaxSpeed" TagType="Base"`, `<Tag Name="MaxSpeed" TagType="Produced"`, []string{"tag MaxSpeed incompatible kind"}, nil, Incompatible},
		"constant":          {`Constant="true"`, `Constant="false"`, []string{"tag MaxSpeed incompatible constant"}, nil, Incompatible},
		"constant not told": {`Constant="true"`, ``, []string{"tag MaxSpeed indeterminate constant"}, nil, Indeterminate},
		"access":            {`Constant="true" ExternalAccess="Read/Write"`, `Constant="true" ExternalAccess="Read Only"`, []string{"tag MaxSpeed incompatible access", "tag MaxSpeed incompatible effective-access"}, nil, Incompatible},
		"access not told":   {`Constant="true" ExternalAccess="Read/Write"`, `Constant="true"`, []string{"tag MaxSpeed indeterminate access"}, nil, Indeterminate},
		"access of a storage": {`<Tag Name="Pump" TagType="Base" DataType="Motor" Constant="false" ExternalAccess="Read/Write"`, `<Tag Name="Pump" TagType="Base" DataType="Motor" Constant="false" ExternalAccess="Read Only"`, []string{
			"tag Pump incompatible access", "tag Pump incompatible effective-access", "tag PumpSpeed incompatible effective-access",
		}, nil, Incompatible},
		"usage":          {`<Tag Name="Step"`, `<Tag Usage="Input" Name="Step"`, []string{"tag Program:Main.Step incompatible usage"}, nil, Incompatible},
		"usage local":    {`<Tag Name="Step"`, `<Tag Usage="Local" Name="Step"`, nil, nil, Compatible},
		"usage InOut":    {`<Tag Name="Step"`, `<Tag Usage="InOut" Name="Step"`, []string{"tag Program:Main.Step incompatible usage", "tag Program:Main.Step indeterminate effective-access"}, nil, Incompatible},
		"usage unknown":  {`<Tag Name="Step"`, `<Tag Usage="Shared" Name="Step"`, []string{"tag Program:Main.Step indeterminate usage", "tag Program:Main.Step indeterminate effective-access"}, nil, Indeterminate},
		"alias":          {`AliasFor="Totals[0]"`, `AliasFor="Totals[1]"`, []string{"tag FirstTotal incompatible alias-target"}, nil, Incompatible},
		"alias, no file": {`AliasFor="Totals[0]"`, `AliasFor="Local:1:I.Data"`, []string{"tag FirstTotal indeterminate alias-target"}, nil, Indeterminate},
		"alias on the way": {`AliasFor="Pump.Faulted"`, `AliasFor="PumpSpeed.0"`, []string{
			"tag PumpFaulted incompatible alias-target", "tag PumpFaulted incompatible effective-access",
		}, nil, Incompatible},
		"alias is a tag":       {`TagType="Alias" Radix="Decimal" AliasFor="Totals[0]"`, `TagType="Base" DataType="DINT" Constant="false"`, []string{"tag FirstTotal incompatible kind", "tag FirstTotal incompatible alias-target"}, nil, Incompatible},
		"tag is an open alias": {`TagType="Base" DataType="DINT" Radix="Decimal" Constant="true"`, `TagType="Alias" AliasFor="Local:1:I"`, []string{"tag MaxSpeed incompatible kind", "tag MaxSpeed indeterminate alias-target"}, nil, Incompatible},
		"family":               {`Name="Limits" Family="NoFamily"`, `Name="Limits" Family="StringFamily"`, []string{"type Limits incompatible family"}, nil, Incompatible},
		"family not told":      {`Name="Limits" Family="NoFamily"`, `Name="Limits"`, []string{"type Limits indeterminate family"}, nil, Indeterminate},
		"class":                {`Name="Limits" Family="NoFamily" Class="User"`, `Name="Limits" Family="NoFamily" Class="IO"`, []string{"type Limits incompatible family"}, nil, Incompatible},
		"class not told":       {`Name="Limits" Family="NoFamily" Class="User"`, `Name="Limits" Family="NoFamily"`, []string{"type Limits indeterminate family"}, nil, Indeterminate},
		"member type":          {memberLow, strings.Replace(memberLow, "REAL", "DINT", 1), []string{"type Limits incompatible members"}, nil, Incompatible},
		"member dimension":     {memberLow, strings.Replace(memberLow, `"0"`, `"2"`, 1), []string{"type Limits incompatible members"}, nil, Incompatible},
		"member hidden":        {memberLow, strings.Replace(memberLow, "false", "true", 1), []string{"type Limits incompatible members"}, nil, Incompatible},
		"member name":          {memberLow, strings.Replace(memberLow, "Low", "Lowest", 1), []string{"type Limits incompatible members", "type Limits incompatible members"}, nil, Incompatible},
		"member access":        {memberLow, strings.Replace(memberLow, "Read/Write", "None", 1), []string{"type Limits incompatible member-access"}, nil, Incompatible},
		"member access open":   {memberLow, strings.Replace(memberLow, "Read/Write", "?", 1), []string{"type Limits indeterminate member-access"}, nil, Indeterminate},
		"bit":                  {`BitNumber="0"`, `BitNumber="2"`, []string{"type Motor incompatible members"}, nil, Incompatible},
		"order of members":     {memberLow + `/>`, ``, []string{"type Limits incompatible members"}, nil, Incompatible},
	} {
		s := with(t, tc.from, tc.to)
		if name == "order of members" {
			s = strings.Replace(s, `<Member Name="High" DataType="REAL" Dimension="0" Radix="Float" Hidden="false" ExternalAccess="Read/Write"/>`, "$0"+memberLow+"/>", 1)
			s = strings.Replace(s, "$0", `<Member Name="High" DataType="REAL" Dimension="0" Radix="Float" Hidden="false" ExternalAccess="Read/Write"/>`, 1)
		}
		r := Compare(base, parse(t, s))
		if got := reasons(r); !reflect.DeepEqual(got, tc.want) || r.Outcome != tc.outcome || !reflect.DeepEqual(additions(r), tc.additional) {
			t.Errorf("%s: %s, additional %v\n%s", name, r.Outcome, r.Additional, strings.Join(got, "\n"))
		}
		// Nothing makes a certain difference acceptable.
		if tc.outcome == Incompatible && r.OutcomeAccepting(allCodes...) != Incompatible {
			t.Errorf("%s: a certain difference was accepted", name)
		}
		if tc.outcome == Indeterminate && (r.OutcomeAccepting(allCodes...) != Compatible || r.OutcomeAccepting("other") != Indeterminate) {
			t.Errorf("%s: accepted: %s", name, r.OutcomeAccepting(allCodes...))
		}
		// The other way round, a difference that is certain is certain.
		if back := Compare(parse(t, s), base); len(tc.additional) == 0 && back.Outcome != tc.outcome && name != "tag is safety now" {
			t.Errorf("%s, the other way: %s", name, back.Outcome)
		}
	}
}

var allCodes = []string{
	CodeMissing, CodeExcluded, CodeKind, CodeUsage, CodeType, CodeDimensions, CodeAccess, CodeEffectiveAccess, CodeConstant, CodeAlias,
	CodeMembers, CodeMemberAccess, CodeFamily, CodeNotDescribed, CodeNotSeen, CodeChange,
}

// What a part does not have is not known to be missing; what a whole project
// does not have is.
func TestCompareMissing(t *testing.T) {
	const content = `<DataTypes><DataType Name="T" Family="NoFamily" Class="User"/></DataTypes><Tags><Tag Name="A" TagType="Base" DataType="T" Constant="false" ExternalAccess="Read/Write"/></Tags><Programs><Program Name="P"/></Programs>`
	p := project(t, content)
	for _, tc := range []struct {
		name string
		b    *l5x.Project
		want Outcome
	}{
		{"whole", project(t, ""), Incompatible},
		{"context", parse(t, strings.Replace(fileStart, `="false"`, `="true"`, 1)+fileEnd), Indeterminate},
		{"context not told", parse(t, strings.Replace(fileStart, `ContainsContext="false"`, ``, 1)+fileEnd), Indeterminate},
		{"context not understood", parse(t, strings.Replace(fileStart, `="false"`, `="no"`, 1)+fileEnd), Indeterminate},
		{"program", parse(t, strings.Replace(fileStart, `"Controller"`, `"Program"`, 1)+fileEnd), Indeterminate},
	} {
		r := Compare(p, tc.b)
		for kind, name := range map[DeclarationKind]string{DeclaredType: "t", DeclaredTag: "a", DeclaredProgram: "program:p"} {
			if got := outcomeOf(t, r, kind, name); got != tc.want {
				t.Errorf("%s: %s %s is %s", tc.name, kind, name, got)
			}
		}
		if r.Outcome != tc.want {
			t.Errorf("%s: %s", tc.name, r.Outcome)
		}
	}
	// A type can be among those that are encoded, a tag cannot.
	r := Compare(p, project(t, `<DataTypes><EncodedData/></DataTypes>`))
	if outcomeOf(t, r, DeclaredType, "T") != Indeterminate || outcomeOf(t, r, DeclaredProgram, "Program:P") != Incompatible {
		t.Errorf("encoded types: %v", reasons(r))
	}
	r = Compare(p, project(t, `<AddOnInstructionDefinitions><AddOnInstructionDefinition Name="T"/></AddOnInstructionDefinitions>`+content[strings.Index(content, "<Tags>"):]))
	if want := []string{"type T incompatible type"}; !reflect.DeepEqual(reasons(r), want) || outcomeOf(t, r, DeclaredTag, "A") != Incompatible {
		t.Errorf("an instruction: %v", reasons(r))
	}
}

// A type that the other project uses and does not describe is there, and
// nobody can say whether it is the same.
func TestCompareTypeNotDescribedThere(t *testing.T) {
	named := func(types string) *l5x.Project {
		return project(t, `<DataTypes>`+types+typeOf("O", memberOf("M", "Inner", ""))+`</DataTypes><Tags>`+tagOf("A", "Timer2", "")+`</Tags><Programs><Program Name="P"><Tags>`+tagOf("B", "Three", "")+`</Tags></Program></Programs>`)
	}
	for name, want := range map[string]Outcome{"Inner": Indeterminate, "TIMER2": Indeterminate, "Three": Indeterminate, "Else": Incompatible} {
		r := Compare(named(typeOf(name, memberOf("X", "DINT", ""))), named(""))
		if got := outcomeOf(t, r, DeclaredType, name); got != want {
			t.Errorf("%s: %s, %v", name, got, reasons(r))
		}
	}
}

// The time a comparison takes does not grow with the square of the project.
func TestCompareManyTypes(t *testing.T) {
	var b strings.Builder
	for i := range 100000 {
		fmt.Fprintf(&b, `<Member Name="M%d" DataType="T%d"/>`, i, i)
	}
	p := project(t, `<DataTypes>`+typeOf("Many", b.String())+`</DataTypes>`)
	if d, _ := Compare(p, p).Declaration(DeclaredType, "Many"); d.Outcome != Indeterminate || len(d.Needs) != 100000 {
		t.Errorf("%s, needs %d", d.Outcome, len(d.Needs))
	}
}

// The difference of a type is that of every type and tag made of it, and of
// no other.
func TestCompareNeeds(t *testing.T) {
	content := func(inner string) string {
		return `<DataTypes>` + typeOf("Outer", memberOf("I", "Inner", `Dimension="2"`)+memberOf("J", "Inner", "")+memberOf("N", "DINT", "")) + typeOf("Inner", inner) + typeOf("Free", "") + `</DataTypes><Tags>` +
			tagOf("O", "Outer", "") + aliasOf("Part", "O.J", "Read/Write") + aliasOf("Number", "O.N", "Read/Write") + tagOf("F", "Free", "") + tagOf("T", "TIMER", "") + tagOf("T2", "timer", "") + `</Tags>`
	}
	r := Compare(project(t, content(memberOf("X", "DINT", ""))), project(t, content(memberOf("X", "INT", ""))))
	for name, want := range map[string]Outcome{
		"type Outer": Incompatible, "type Inner": Incompatible, "type Free": Compatible, "type TIMER": Indeterminate,
		"tag O": Incompatible, "tag Part": Incompatible, "tag Number": Compatible, "tag F": Compatible, "tag T": Indeterminate, "tag T2": Indeterminate,
	} {
		kind, n, _ := strings.Cut(name, " ")
		if got := outcomeOf(t, r, DeclarationKind(kind), n); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
	if want := []string{"type Inner incompatible members", "type TIMER indeterminate type-not-described"}; !reflect.DeepEqual(reasons(r), want) {
		t.Errorf("%v", reasons(r))
	}
	if d, _ := r.Declaration(DeclaredType, "Outer"); len(d.Needs) != 1 || d.Needs[0].Name != "Inner" {
		t.Errorf("needs %v", d.Needs)
	}
}

// What is left out does not count, and is not Compatible either.
func TestCompareExcluded(t *testing.T) {
	safety := `<Tags>` + tagOf("S", "DINT", `Class="Safety"`) + `</Tags><Programs><Program Name="P" Class="Safety"/></Programs>`
	r := Compare(project(t, safety), project(t, safety))
	if want := []string{"tag S excluded excluded", "program Program:P excluded excluded"}; r.Outcome != Excluded || !reflect.DeepEqual(reasons(r), want) {
		t.Errorf("%s, %v", r.Outcome, reasons(r))
	}
	if r.OutcomeAccepting(allCodes...) != Excluded {
		t.Error("accepted")
	}
	r = Compare(project(t, safety), project(t, `<Tags>`+tagOf("S", "DINT", "")+tagOf("N", "DINT", "")+`</Tags><Programs><Program Name="P"><Tags>`+tagOf("X", "DINT", "")+`</Tags></Program></Programs>`))
	if want := []string{"tag N"}; r.Outcome != Excluded || !reflect.DeepEqual(additions(r), want) {
		t.Errorf("%s, additional %v", r.Outcome, r.Additional)
	}
	r = Compare(project(t, strings.Replace(safety, "<Tags>", "<Tags>"+tagOf("N", "DINT", ""), 1)), project(t, `<Tags>`+tagOf("N", "DINT", "")+`</Tags>`))
	if r.Outcome != Compatible {
		t.Errorf("%s, %v", r.Outcome, reasons(r))
	}
	if r = Compare(project(t, ""), project(t, "")); r.Outcome != Indeterminate {
		t.Errorf("nothing compared: %s", r.Outcome)
	}
}

func TestOutcomeText(t *testing.T) {
	for want, o := range map[string]Outcome{"compatible": Compatible, "incompatible": Incompatible, "indeterminate": Indeterminate, "excluded": Excluded} {
		if o.String() != want {
			t.Errorf("%s, want %s", o, want)
		}
	}
	var zero Declaration
	if zero.Outcome == Compatible {
		t.Error("an outcome that nobody set is compatible")
	}
	if _, ok := (&Report{}).Declaration(DeclaredTag, "X"); ok {
		t.Error("a declaration of an empty report")
	}
}

// A message is one line, whatever the files hold.
func TestReasonsAreGraphic(t *testing.T) {
	const bad = "X&#10;Y&#9;\u202eZ\u009b31m"
	content := func(more string) string {
		return `<DataTypes><DataType Name="T" Family="` + bad + more + `" Class="` + bad + `"><Members>` + memberOf("M", bad+more, "") + `</Members></DataType></DataTypes><Tags>` +
			tagOf("A", bad+more, `Usage="`+bad+more+`"`) + tagOf("T1", "T", "") + aliasOf("B", bad+more, "Read/Write") + `</Tags>`
	}
	n := 0
	for _, d := range Compare(project(t, content("")), project(t, content("2"))).Declarations {
		for _, x := range d.Reasons {
			n++
			if strings.ContainsFunc(x.Msg, func(r rune) bool { return !strconv.IsGraphic(r) }) {
				t.Errorf("%s: %q", d.Name, x.Msg)
			}
		}
	}
	if n < 6 {
		t.Errorf("only %d reasons", n)
	}
}

// A reason about a member names it, apart from the message.
func TestReasonNamesTheMember(t *testing.T) {
	const low = `<Member Name="Low" DataType="REAL" Dimension="0" Radix="Float" Hidden="false" ExternalAccess="Read/Write"`
	base := parse(t, readDemo(t))
	for name, tc := range map[string]struct {
		to   string
		want []string
	}{
		"type":   {strings.Replace(low, "REAL", "DINT", 1), []string{"members Low"}},
		"access": {strings.Replace(low, "Read/Write", "None", 1), []string{"member-access Low"}},
		"name":   {strings.Replace(low, "Low", "Lowest", 1), []string{"members Low", "members Lowest"}},
	} {
		d, _ := Compare(base, parse(t, with(t, low, tc.to))).Declaration(DeclaredType, "Limits")
		var got []string
		for _, x := range d.Reasons {
			got = append(got, x.Code+" "+x.Member)
			if !strings.Contains(x.Msg, x.Member) {
				t.Errorf("%s: %q is not in %q", name, x.Member, x.Msg)
			}
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: %q", name, got)
		}
	}
	r := Compare(base, parse(t, with(t, `<Tag Name="MaxSpeed"`, `<Tag Name="MinSpeed"`)))
	if d, _ := r.Declaration(DeclaredTag, "MaxSpeed"); d.Reasons[0].Member != "" {
		t.Errorf("a tag: %+v", d.Reasons)
	}
}
