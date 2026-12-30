// SPDX-License-Identifier: MIT

package logixproject

import (
	"bytes"
	"reflect"
	"strings"
	"testing"

	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/logix"
)

const safetyTag = `<Tag Name="S" TagType="Base" DataType="DINT" Class="Safety"/>`

// That a controller's tags did not change shows that the comparison is
// consistent, and nothing else.
func TestNothingComparedIsNotCompatible(t *testing.T) {
	_, c := serve(t, nil, []demoTag{{"A", cip.TypeDINT, 0, nil, logix.AccessReadWrite}})
	for name, tc := range map[string]struct {
		content string
		want    Outcome
	}{
		"empty":            {"", Indeterminate},
		"empty scopes":     {"<DataTypes/><Tags/><Programs/>", Indeterminate},
		"excluded tag":     {"<Tags>" + safetyTag + "</Tags>", Excluded},
		"excluded program": {`<Programs><Program Name="P" Class="Safety"/></Programs>`, Excluded},
	} {
		p := project(t, tc.content)
		for side, r := range map[string]*Report{"controller": compareWith(t, c, p), "project": Compare(p, project(t, ""))} {
			if r.Outcome != tc.want || r.OutcomeAccepting(accept(allCodes...)...) != tc.want {
				t.Errorf("%s, %s: %s, and %s when all is accepted", name, side, r.Outcome, r.OutcomeAccepting(accept(allCodes...)...))
			}
		}
	}
}

// How a controller lists an alias or a parameter is not documented: whatever
// it lists, or does not, no difference is certain.
func TestNoCertainDifferenceForAnAlias(t *testing.T) {
	content := `<DataTypes>` + typeOf("Inner", memberOf("X", "DINT", "")) + typeOf("Outer", memberOf("I", "Inner", "")) + `</DataTypes>`
	rw, ro := logix.AccessReadWrite, logix.AccessReadOnly
	inner := logix.Template{ID: 0x210, Name: "Inner", Handle: 0x2100, Size: 4, Members: []logix.Member{atom("X", cip.TypeREAL, 0, 0)}}
	outer := logix.Template{ID: 0x211, Name: "Outer", Handle: 0x2110, Size: 4, Members: []logix.Member{nested("I", 0x210, 0, 0)}}
	other := logix.Template{ID: 0x212, Name: "Other", Handle: 0x2120, Size: 4, Members: []logix.Member{atom("X", cip.TypeDINT, 0, 0)}}
	program := func(tag string) string {
		return `<Programs><Program Name="M"><Tags>` + tag + `</Tags></Program></Programs>`
	}
	const hidden = `<Tag Name="B" TagType="Base" DataType="Outer" Constant="false" ExternalAccess="None"/>`
	for name, tc := range map[string]struct {
		content string
		listed  []demoTag
	}{
		"not described, access":     {`<Tags>` + aliasOf("A", "Local:1:I.Data", "Read/Write") + `</Tags>`, []demoTag{{"A", cip.TypeDINT, 0, nil, ro}}},
		"not described, not listed": {`<Tags>` + aliasOf("A", "Local:1:I.Data", "Read/Write") + `</Tags>`, nil},
		"described, not listed":     {`<Tags>` + hidden + aliasOf("A", "B.I.X", "Read/Write") + `</Tags>`, nil},
		"described, access":         {`<Tags>` + hidden + aliasOf("A", "B.I.X", "Read/Write") + `</Tags>`, []demoTag{{"A", cip.TypeDINT, 0, nil, ro}}},
		"another type":              {`<Tags>` + hidden + aliasOf("A", "B.I", "Read/Write") + `</Tags>`, []demoTag{{"A", 0, 0x212, nil, rw}}},
		"another size":              {`<Tags>` + hidden + aliasOf("A", "B.I", "Read/Write") + `</Tags>`, []demoTag{{"A", 0, 0x210, []int{2}, rw}}},
		"members":                   {`<Tags>` + hidden + aliasOf("A", "B.I", "Read/Write") + `</Tags>`, []demoTag{{"A", 0, 0x210, nil, rw}}},
		"members of a member":       {`<Tags>` + hidden + aliasOf("A", "B", "Read/Write") + `</Tags>`, []demoTag{{"A", 0, 0x211, nil, rw}}},
		"parameter, not listed":     {program(tagOf("A", "Outer", `Usage="InOut"`)), []demoTag{{"Program:M.Z", cip.TypeDINT, 0, nil, rw}}},
		"parameter, members":        {program(tagOf("A", "Outer", `Usage="InOut"`)), []demoTag{{"Program:M.A", 0, 0x211, nil, rw}}},
		"parameter, type":           {program(tagOf("A", "Outer", `Usage="Input"`)), []demoTag{{"Program:M.A", cip.TypeDINT, 0, nil, rw}}},
	} {
		_, c := serve(t, []logix.Template{inner, outer, other}, tc.listed)
		r := compareWith(t, c, project(t, content+tc.content))
		if r.Outcome != Indeterminate || strings.Contains(strings.Join(reasons(r), " "), " incompatible ") {
			t.Errorf("%s: %s\n%s", name, r.Outcome, strings.Join(reasons(r), "\n"))
		}
	}

	// The same type shown by a base tag differs for certain, wherever the
	// alias stands in the file, and with it everything made of the type.
	base := strings.Replace(hidden, `"None"`, `"Read/Write"`, 1)
	listed := []demoTag{{"A", 0, 0x210, nil, rw}, {"B", 0, 0x211, nil, rw}}
	var before []string
	for _, tags := range []string{aliasOf("A", "B.I", "Read/Write") + base, base + aliasOf("A", "B.I", "Read/Write")} {
		_, c := serve(t, []logix.Template{inner, outer, other}, listed)
		r := compareWith(t, c, project(t, content+`<Tags>`+tags+`</Tags>`))
		for _, d := range []struct {
			kind DeclarationKind
			name string
		}{{DeclaredType, "Inner"}, {DeclaredType, "Outer"}, {DeclaredTag, "B"}, {DeclaredTag, "A"}} {
			if got := outcomeOf(t, r, d.kind, d.name); got != Incompatible {
				t.Errorf("%s %s: %s", d.kind, d.name, got)
			}
		}
		d, _ := r.Declaration(DeclaredType, "Inner")
		var got []string
		for _, x := range d.Reasons {
			got = append(got, x.Outcome.String()+" "+x.Msg)
		}
		if before != nil && !reflect.DeepEqual(got, before) {
			t.Errorf("the order of the tags counts: %v, %v", got, before)
		}
		before = got
	}
}

// Of a program that the other project leaves out, nothing is known.
func TestCompareInsideExcludedProgram(t *testing.T) {
	program := func(attr, tags string) string {
		return `<Programs><Program Name="P" ` + attr + `><Tags>` + tags + `</Tags></Program></Programs>`
	}
	p := project(t, program("", tagOf("X", "DINT", "")+aliasOf("Y", "X", "Read/Write")))
	r := Compare(p, project(t, program(`Class="Safety"`, tagOf("X", "DINT", ""))))
	want := []string{"program Program:P indeterminate excluded", "tag Program:P.X indeterminate excluded", "tag Program:P.Y indeterminate excluded"}
	if got := reasons(r); r.Outcome != Indeterminate || !reflect.DeepEqual(got, want) {
		t.Errorf("%s\n%s", r.Outcome, strings.Join(got, "\n"))
	}
	// A program that is there and does not have the tag is another matter.
	if r := Compare(p, project(t, program("", ""))); outcomeOf(t, r, DeclaredTag, "Program:P.X") != Incompatible {
		t.Errorf("%v", reasons(r))
	}
}

// What a selection leads to and the file leaves out is in its text.
func TestSelectionExcludedTarget(t *testing.T) {
	alias := aliasOf("A", "S.3", "Read/Write")
	inProgram := func(tags, more string) string {
		return `<Programs><Program Name="P"><Tags>` + tags + `</Tags></Program>` + more + `</Programs>`
	}
	far := aliasOf("A", `\Q.S.3`, "Read/Write")
	for name, tc := range map[string]struct {
		tag, absent, excluded, line string
	}{
		"controller": {"A", `<Tags>` + alias + `</Tags>`, `<Tags>` + alias + safetyTag + `</Tags>`, "s"},
		"over an alias": {"B", `<Tags>` + alias + aliasOf("B", "A", "Read Only") + `</Tags>`,
			`<Tags>` + alias + aliasOf("B", "A", "Read Only") + safetyTag + `</Tags>`, "s"},
		"program":                       {"Program:P.A", inProgram(alias, ""), inProgram(alias+safetyTag, ""), "program:p.s"},
		"controller, from a program":    {"Program:P.A", inProgram(alias, ""), `<Tags>` + safetyTag + `</Tags>` + inProgram(alias, ""), "s"},
		"tag of another program":        {"Program:P.A", inProgram(far, `<Program Name="Q"/>`), inProgram(far, `<Program Name="Q"><Tags>`+safetyTag+`</Tags></Program>`), "program:q.s"},
		"another program, left out too": {"Program:P.A", inProgram(far, ""), inProgram(far, `<Program Name="Q" Class="Safety"/>`), "program:q"},
	} {
		text := func(content string) string {
			var b bytes.Buffer
			must(t, WriteSelection(&b, project(t, content), []string{tc.tag}))
			return b.String()
		}
		absent, excluded := text(tc.absent), text(tc.excluded)
		if want := absent + "excluded\t\"" + tc.line + "\"\n"; excluded != want {
			t.Errorf("%s:\n%s\nwant\n%s", name, excluded, want)
		}
	}
	// Neither is resolved, and that the tag is declared still counts.
	var b bytes.Buffer
	must(t, WriteSelection(&b, project(t, inProgram(far, `<Program Name="Q"><Tags>`+tagOf("S", "DINT", "")+`</Tags></Program>`)), []string{"Program:P.A"}))
	if want := "unresolved\nprogram\t\"q\"\ntag\t\"s\"\tbase\t\"\"\t\"dint\"\t-\tread-write\tno\n"; !strings.HasSuffix(b.String(), want) {
		t.Errorf("%s", b.String())
	}
	// Only what the selection needs: another safety tag is not in it.
	p := project(t, `<Tags>`+alias+tagOf("N", "DINT", "")+safetyTag+`</Tags>`)
	b.Reset()
	must(t, WriteSelection(&b, p, []string{"N"}))
	if strings.Contains(b.String(), "excluded") {
		t.Errorf("%s", b.String())
	}
}
