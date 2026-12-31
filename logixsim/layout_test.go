// SPDX-License-Identifier: MIT

package logixsim

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/l5x"
	"github.com/otfabric/go-ethernetip/logix"
)

const (
	fileStart = `<RSLogix5000Content SchemaRevision="1.0" SoftwareRevision="35.00" TargetType="Controller" ContainsContext="false"><Controller Use="Target" Name="C">`
	fileEnd   = `</Controller></RSLogix5000Content>`
	rw        = `ExternalAccess="Read/Write"`
)

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func project(t testing.TB, content string) *l5x.Project {
	t.Helper()
	p, err := l5x.Parse(strings.NewReader(fileStart + content + fileEnd))
	must(t, err)
	return p
}

// typeOf declares a type with members such as "Speed DINT", "Hours INT[4]",
// "ZZZZ SINT hidden" and "On BIT ZZZZ 3".
func typeOf(name string, members ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, `<DataType Name="%s" Family="NoFamily" Class="User"><Members>`, name)
	for _, m := range members {
		f := strings.Fields(m)
		typ, n, _ := strings.Cut(strings.TrimSuffix(f[1], "]"), "[")
		if n == "" {
			n = "0"
		}
		more := rw
		switch {
		case f[1] == "BIT":
			more += fmt.Sprintf(` Target="%s" BitNumber="%s"`, f[2], f[3])
		case len(f) > 2:
			more += ` Hidden="true"`
		}
		fmt.Fprintf(&b, `<Member Name="%s" DataType="%s" Dimension="%s" %s/>`, f[0], typ, n, more)
	}
	return b.String() + `</Members></DataType>`
}

func types(t testing.TB, ts ...string) *l5x.Project {
	t.Helper()
	return project(t, `<DataTypes>`+strings.Join(ts, "")+`</DataTypes>`)
}

func atom(name string, typ cip.DataType, n, off int) logix.Member {
	dims := min(n, 1)
	if typ == cip.TypeBOOL {
		dims = 0
	}
	return logix.Member{Name: name, Type: logix.NewAtomicType(typ, dims, 0), Info: uint16(n), Offset: uint32(off)}
}

// The two complete structures of 1756-PM020H: STRUCT_B (pages 47 to 50) and
// STRUCT_A (pages 61 and 62).
func TestLayoutsOfTheManual(t *testing.T) {
	ls, fs := Layouts(types(t,
		typeOf("STRUCT_B", "ZZZZZZZZZZSTRUCT_B0 SINT hidden", "pilot_on BIT ZZZZZZZZZZSTRUCT_B0 0", "hourlyCount INT[12]", "rate REAL"),
		typeOf("STRUCT_A", "ZZZZZZZZZZSTRUCT_A0 SINT hidden", "limit4 BIT ZZZZZZZZZZSTRUCT_A0 0", "limit7 BIT ZZZZZZZZZZSTRUCT_A0 1", "travel DINT", "errors SINT", "wear REAL")))
	if len(fs) != 0 || len(ls) != 2 {
		t.Fatalf("%+v, %+v", ls, fs)
	}
	want := []logix.Template{
		{ID: 0x100, Name: "STRUCT_B", Handle: 0x1100, Size: 32, Members: []logix.Member{
			atom("ZZZZZZZZZZSTRUCT_B0", cip.TypeSINT, 0, 0), atom("pilot_on", cip.TypeBOOL, 0, 0), atom("hourlyCount", cip.TypeINT, 12, 4), atom("rate", cip.TypeREAL, 0, 28)}},
		{ID: 0x101, Name: "STRUCT_A", Handle: 0x1101, Size: 16, Members: []logix.Member{
			atom("ZZZZZZZZZZSTRUCT_A0", cip.TypeSINT, 0, 0), atom("limit4", cip.TypeBOOL, 0, 0), atom("limit7", cip.TypeBOOL, 1, 0),
			atom("travel", cip.TypeDINT, 0, 4), atom("errors", cip.TypeSINT, 0, 8), atom("wear", cip.TypeREAL, 0, 12)}},
	}
	for i := range want {
		if !reflect.DeepEqual(ls[i].Template, want[i]) {
			t.Errorf("%+v, want %+v", ls[i].Template, want[i])
		}
	}
	if want := []string{RuleBit, RuleSINT, RuleWord, RuleArray, RuleSize}; !slices.Equal(ls[0].Rules, want) {
		t.Errorf("rules %v", ls[0].Rules)
	}
}

func TestRules(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range Rules() {
		if r.ID == "" || r.Text == "" || r.Evidence == "" || seen[r.ID] {
			t.Errorf("%+v", r)
		}
		seen[r.ID] = true
	}
	Rules()[0].ID = "changed"
	if Rules()[0].ID != RuleBit {
		t.Error("the rules can be changed")
	}
}

// offsets returns the offsets of the members and the size of the last type, or
// why it has no layout.
func offsets(t *testing.T, ts ...string) (string, string) {
	t.Helper()
	p := types(t, ts...)
	ls, fs := Layouts(p)
	last := p.Types[len(p.Types)-1].Name
	for _, f := range fs {
		if f.Name == last {
			if f.Code != CodeLayout || f.Kind != FoundType || !f.LeftOut {
				t.Errorf("%+v", f)
			}
			return "", f.Msg
		}
	}
	for _, l := range ls {
		if l.Type == last {
			s := ""
			for _, m := range l.Template.Members {
				s += fmt.Sprint(m.Offset, " ")
			}
			return s + fmt.Sprint(l.Template.Size), ""
		}
	}
	t.Fatalf("%s is neither placed nor found", last)
	return "", ""
}

func TestLayoutPlaces(t *testing.T) {
	limits := typeOf("Limits", "Low REAL", "High REAL")
	for _, c := range []struct {
		want  string
		types []string
	}{
		{"0 1 2 3 4", []string{typeOf("T", "A SINT", "B SINT", "C SINT", "D SINT")}},
		{"0 1 2 4 8", []string{typeOf("T", "A SINT", "B SINT", "C SINT", "D INT")}},
		{"0 2 4", []string{typeOf("T", "A INT", "B INT")}},
		{"0 2 4 8", []string{typeOf("T", "A INT", "B INT", "C INT")}},
		{"0 4 12", []string{typeOf("T", "A SINT", "B BOOL[64]")}},
		{"0 4 12", []string{limits, typeOf("T", "A INT", "L Limits")}},
		{"0 4 92", []string{typeOf("T", "A SINT", "S STRING")}},
		{"0 12 24", []string{typeOf("T", "A TIMER", "B counter")}},
		{"0 4 8", []string{typeOf("T", "A DINT", "B SINT[3]")}},
	} {
		if got, why := offsets(t, c.types...); got != c.want {
			t.Errorf("%v: %q %s, want %q", c.types, got, why, c.want)
		}
	}
}

// What is not shown by any evidence has no layout, and the reason names the
// member.
func TestLayoutRefuses(t *testing.T) {
	limits := typeOf("Limits", "Low REAL", "High REAL")
	for _, c := range []struct {
		why   string
		types []string
	}{
		{"member B: no evidence for where an INT starts after octet 1", []string{typeOf("T", "A SINT", "B INT")}},
		{"member B: no evidence for where an array of INT starts after octet 2", []string{typeOf("T", "A INT", "B INT[2]")}},
		{"member B: no evidence for where an array of SINT starts after octet 1", []string{typeOf("T", "A SINT", "B SINT[2]")}},
		{"member A: no evidence for where a member of the type LINT starts", []string{typeOf("T", "A LINT")}},
		{"member A: no evidence for where a member of the type LREAL[2] starts", []string{typeOf("T", "A LREAL[2]")}},
		{"member A: no evidence for where a member of the type BOOL[8] starts", []string{typeOf("T", "A BOOL[8]")}},
		{"member A: no evidence for the layout of an array of structures (Limits[2])", []string{limits, typeOf("T", "A Limits[2]")}},
		{"member A: CONTROL: the file does not describe it, and there is no evidence for it", []string{typeOf("T", "A CONTROL")}},
		{"member A: Inner: member X: no evidence for where a member of the type ULINT starts", []string{typeOf("Inner", "X ULINT"), typeOf("T", "A Inner")}},
		{"it has no members", []string{`<DataType Name="T" Family="NoFamily" Class="User"/>`}},
		{`class "Other" and family "NoFamily" have no known meaning`, []string{strings.Replace(typeOf("T", "A DINT"), `Class="User"`, `Class="Other"`, 1)}},
		{"member A: an array of 70000 elements", []string{typeOf("T", "A DINT[70000]")}},
	} {
		if got, why := offsets(t, c.types...); why != c.why {
			t.Errorf("%q, %q, want %q", got, why, c.why)
		}
	}
}

// The types of the tags count too, once each.
func TestLayoutsOfTags(t *testing.T) {
	ls, fs := Layouts(project(t, `<Tags>`+tag("A", "TIMER", rw, "")+tag("B", "timer", rw, "")+tag("C", "MESSAGE", rw, "")+`</Tags><Programs><Program Name="P"><Tags>`+tag("D", "COUNTER", rw, "")+`</Tags></Program></Programs>`))
	if len(fs) != 0 || len(ls) != 2 || ls[0].Type != "TIMER" || ls[1].Type != "COUNTER" {
		t.Errorf("%+v, %+v", ls, fs)
	}
}

// A template tells a client that a member is hidden by its name only. What the
// file and the name say has to agree: a host that a client can name would let it
// write BOOLs that are Read Only.
func TestLayoutHidden(t *testing.T) {
	seen := func(s string) string { return strings.Replace(s, ` Hidden="true"`, ` Hidden="false"`, 1) }
	for _, c := range []struct{ why, typ string }{
		{"member Bits: it is hidden in the file, and its name does not tell a client", typeOf("T", "Bits SINT hidden", "On BIT Bits 0")},
		{"member zzzzzzzzzzT0: it is hidden in the file, and its name does not tell a client", typeOf("T", "zzzzzzzzzzT0 SINT hidden", "On BIT zzzzzzzzzzT0 0")},
		{"member Spare: it is hidden in the file, and its name does not tell a client", typeOf("T", "Spare DINT hidden")},
		{"member ZZZZZZZZZZT0: its name is that of a hidden member, and the file does not hide it", seen(typeOf("T", "ZZZZZZZZZZT0 SINT hidden"))},
		{"member __X: its name is that of a hidden member, and the file does not hide it", seen(typeOf("T", "__X DINT hidden"))},
	} {
		if got, why := offsets(t, c.typ); why != c.why {
			t.Errorf("%q, %q, want %q", got, why, c.why)
		}
	}
	if got, why := offsets(t, typeOf("T", "ZZZZZZZZZZT0 SINT hidden", "On BIT ZZZZZZZZZZT0 0", "__X DINT hidden")); got != "0 0 4 8" {
		t.Errorf("%q, %q", got, why)
	}
}

func TestLayoutLimits(t *testing.T) {
	// 65535 REALs in each of a chain of types: above 16 MiB.
	chain := []string{typeOf("L0", "A REAL[65535]")}
	for i := range 7 {
		chain = append(chain, typeOf(fmt.Sprintf("L%d", i+1), fmt.Sprintf("A L%d", i), fmt.Sprintf("B L%d", i)))
	}
	if got, why := offsets(t, chain...); !strings.Contains(why, "larger than 16 MiB") {
		t.Errorf("%q, %q", got, why)
	}
	// More types than user-defined template numbers.
	var many []string
	for i := range lastTemplate - firstTemplate + 2 {
		many = append(many, typeOf(fmt.Sprintf("T%d", i), "A DINT"))
	}
	ls, fs := Layouts(types(t, many...))
	if len(ls) != len(many)-1 || len(fs) != 1 || !strings.Contains(fs[0].Msg, "more data types") || ls[len(ls)-1].Template.ID != lastTemplate {
		t.Errorf("%d layouts, %+v", len(ls), fs)
	}
}
