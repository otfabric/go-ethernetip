// SPDX-License-Identifier: MIT

package l5x

import (
	"math"
	"strings"
	"testing"
)

// one parses a tag with this value.
func one(t *testing.T, typ, more, data string) (*Project, *Value) {
	t.Helper()
	p := project(t, types(motorType)+tags(baseTag("A", typ, more, data)))
	return p, &tag(t, p, "", "A").Value
}

var motorType = dataType("Motor",
	memberOf("Speed", "DINT", "")+memberOf("H", "SINT", `Hidden="true"`)+
		memberOf("On", "BIT", `Target="H" BitNumber="0"`)+memberOf("Hours", "INT", `Dimension="2"`)+
		memberOf("Start", "DT", "")) +
	dataType("Pair", memberOf("X", "DINT", "")+memberOf("Y", "DINT", "")) +
	`<DataType Name="Short" Family="StringFamily" Class="User"><Members>` +
	memberOf("LEN", "DINT", "") + memberOf("DATA", "SINT", `Dimension="4"`) + `</Members></DataType>` +
	`<DataType Name="Odd" Family="StringFamily" Class="User"><Members/></DataType>`

func TestSingleValues(t *testing.T) {
	const unread = "~"
	for _, tc := range []struct{ typ, text, want string }{
		{"BOOL", "0", "0"}, {"BOOL", "1", "1"}, {"BOOL", "2", unread}, {"BOOL", "true", unread}, {"BOOL", "2#1", "1"},
		{"SINT", "-128", "-128"}, {"SINT", "127", "127"}, {"SINT", "128", unread}, {"SINT", "200", unread}, {"SINT", "-129", unread},
		{"SINT", "16#ff", "-1"}, {"SINT", "16#7f", "127"}, {"SINT", "16#80", "-128"}, {"SINT", "16#1_00", unread}, {"SINT", "'$10'", "16"}, {"SINT", "'A'", "65"}, {"SINT", "'$FF'", "-1"},
		{"INT", "8#000_016", "14"}, {"INT", "8#177_777", "-1"}, {"INT", "194993", unread}, {"INT", "2#1000_0000_0000_0000", "-32768"},
		{"DINT", "'$00$00$00$01'", "1"}, {"DINT", "'$FF$FF$FF$FE'", "-2"}, {"DINT", "'$01'", unread}, {"DINT", "'AB", unread},
		{"DINT", "", unread}, {"DINT", " 1", unread}, {"DINT", "1.0", unread}, {"DINT", "1_000", unread}, {"DINT", "16#", unread}, {"DINT", "0x10", unread},
		{"DINT", "2147483647", "2147483647"}, {"DINT", "2147483648", unread}, {"DINT", "10#5", unread},
		{"LINT", "-9223372036854775808", "-9223372036854775808"}, {"LINT", "16#8000_0000_0000_0000", "-9223372036854775808"}, {"LINT", "9223372036854775808", unread},
		{"LINT", "LDT#1970-01-01-00:00:00.000_000_000Z", unread},
		{"USINT", "255", "255"}, {"USINT", "256", unread}, {"USINT", "-1", unread}, {"UINT", "65535", "65535"}, {"UDINT", "16#ffff_ffff", "4294967295"},
		{"ULINT", "18446744073709551615", "18446744073709551615"},
		{"REAL", "2.1", "2.09999990e+00"}, {"REAL", "-1.5e+003", "-1.50000000e+03"}, {"REAL", "0.0", "0.00000000e+00"}, {"REAL", "0.00000000e+000", "0.00000000e+00"},
		{"REAL", "3.40282306e+038", "3.40282306e+38"}, {"REAL", "1e39", unread}, {"REAL", "1e-60", unread}, {"REAL", "1.#QNAN", unread}, {"REAL", "inf", unread}, {"REAL", "NaN", unread}, {"REAL", "1_0.5", unread}, {"REAL", "", unread}, {"REAL", "1e", unread},
		{"LREAL", "1e300", "1.00000000e+300"}, {"LREAL", "1e309", unread},
		{"DT", "DT#1970-01-01-00:00:00.000_000Z", unread}, {"TIME", "0", unread},
	} {
		_, v := one(t, tc.typ, "", decorated(single(tc.typ, tc.text)))
		if tc.want == unread {
			if v.State != NotUnderstood || v.Kind != KindNone || v.Reason == "" || v.Text != tc.text {
				t.Errorf("%s %q: %+v", tc.typ, tc.text, v)
			}
			continue
		}
		if v.State != Given || number(v) != tc.want {
			t.Errorf("%s %q: %s, %+v; want %s", tc.typ, tc.text, number(v), v, tc.want)
		}
	}
	// A REAL is the nearest float32, and an LREAL the float64.
	_, v := one(t, "REAL", "", decorated(single("REAL", "2.1")))
	if f, ok := v.Real(); !ok || f != float64(float32(2.1)) {
		t.Errorf("REAL %v", f)
	}
	_, v = one(t, "LREAL", "", decorated(single("LREAL", "2.1")))
	if f, ok := v.Real(); !ok || math.Float64bits(f) != math.Float64bits(2.1) {
		t.Errorf("LREAL %v", f)
	}
}

func text(length, s string) string {
	return `<Data Format="String" Length="` + length + `">` + "\n<![CDATA[" + s + "]]>\n</Data>"
}

func TestStrings(t *testing.T) {
	for _, tc := range []struct {
		typ, length, text, want string
		ok                      bool
	}{
		{"STRING", "6", "'Line 1'", "Line 1", true},
		{"STRING", "3", "' a '", " a ", true},
		{"STRING", "0", "''", "", true},
		{"STRING", "0", "", "", true},
		{"STRING", "9", "'$$$'$t$l$p$r$01$fF\"'", "$'\t\n\f\r\x01\xff\"", true},
		{"STRING", "4", "'$T$L$P$R'", "\t\n\f\r", true},
		{"Short", "4", "'abcd'", "abcd", true},
		{"Short", "5", "'abcde'", "", false},
		{"Odd", "1", "'a'", "", false},
		{"STRING", "2", "'a'", "", false},
		{"STRING", "", "'a'", "", false},
		{"STRING", "1", "", "", false},
		{"STRING", "1", "a", "", false},
		{"STRING", "1", "'a", "", false},
		{"STRING", "1", "'", "", false},
		{"STRING", "3", "'a'b'", "", false},
		{"STRING", "1", "'$'", "", false},
		{"STRING", "1", "'$0'", "", false},
		{"STRING", "1", "'$n'", "", false},
		{"STRING", "1", "'$+1'", "", false},
		{"STRING", "2", "'é'", "", false},
	} {
		_, v := one(t, tc.typ, "", text(tc.length, tc.text))
		got, ok := v.Str()
		if ok != tc.ok || ok && got != tc.want || !ok && v.State != NotUnderstood {
			t.Errorf("%s(%s) %q: %q %v %+v", tc.typ, tc.length, tc.text, got, ok, v)
		}
	}
}

const (
	speed = `<DataValueMember Name="Speed" DataType="DINT" Value="5"/>`
	on    = `<DataValueMember Name="On" DataType="BOOL" Value="1"/>`
	hours = `<ArrayMember Name="Hours" DataType="INT" Dimensions="2"><Element Index="[0]" Value="1"/><Element Index="[1]" Value="2"/></ArrayMember>`
	start = `<DataValueMember Name="Start" DataType="DT" Value="DT#1970"/>`
)

func structure(typ, s string) string {
	return `<Structure DataType="` + typ + `">` + s + `</Structure>`
}

func array(typ, dims, s string) string {
	return `<Array DataType="` + typ + `" Dimensions="` + dims + `">` + s + `</Array>`
}

func element(index, value string) string {
	return `<Element Index="[` + index + `]" Value="` + value + `"/>`
}

// A value has the state that the file supports: what is absent, does not fit
// or is in another form never becomes a value.
func TestStates(t *testing.T) {
	x := `<DataValueMember Name="X" DataType="DINT" Value="1"/>`
	y := `<DataValueMember Name="Y" DataType="DINT" Value="2"/>`
	for _, tc := range []struct {
		name, typ, dims, data string
		state                 State
		reason                string
		severity              Severity
	}{
		{"no data", "DINT", "", "", NotGiven, "", Info},
		{"only L5K", "DINT", "", `<Data Format="L5K">1</Data>`, NotUnderstood, "only in the form L5K", Info},
		{"raw and L5K", "DINT", "", `<Data>01 00</Data><Data Format="L5K">1</Data>`, NotUnderstood, "only in the form Raw, L5K", Info},
		{"many forms", "DINT", "", strings.Repeat(`<Data/>`, 20), NotUnderstood, "Raw, Raw", Info},
		{"decorated after L5K", "DINT", "", `<Data>00</Data><Data Format="L5K">1</Data>` + decorated(single("DINT", "2")), Given, "", Info},
		{"L5K after decorated", "DINT", "", decorated(single("DINT", "2")) + `<Data Format="L5K">1</Data>`, NotUnderstood, "the form L5K after", Info},
		{"decorated twice", "DINT", "", decorated(single("DINT", "2")) + decorated(single("DINT", "2")), NotUnderstood, "the form Decorated after", Info},
		{"empty", "DINT", "", decorated(""), NotUnderstood, "not one value", Info},
		{"two values", "DINT", "", decorated(single("DINT", "1") + single("DINT", "1")), NotUnderstood, "not one value", Info},
		{"another element", "DINT", "", decorated("<Thing/>"), NotUnderstood, "not known", Info},
		{"no type", "DINT", "", decorated(`<DataValue Value="1"/>`), NotUnderstood, "another data type", Warning},
		{"another type", "DINT", "", decorated(single("INT", "1")), NotUnderstood, "another data type", Warning},
		{"out of range", "INT", "", decorated(single("INT", "40000")), NotUnderstood, "outside the range", Warning},
		{"text in the element", "DINT", "", decorated(`<DataValue DataType="DINT">1</DataValue>`), NotUnderstood, "not the single value", Warning},
		{"structure for a number", "DINT", "", decorated(structure("DINT", x)), NotUnderstood, "not the single value", Warning},
		{"array for a number", "DINT", "", decorated(array("DINT", "1", element("0", "1"))), NotUnderstood, "an array for a single value", Warning},
		{"number for an array", "DINT", "2", decorated(single("DINT", "1")), NotUnderstood, "other dimensions", Warning},
		{"other dimensions", "DINT", "2", decorated(array("DINT", "3", "")), NotUnderstood, "other dimensions", Warning},
		{"bad dimensions", "DINT", "2", decorated(array("DINT", "2 2", element("0", "1"))), NotUnderstood, "without valid dimensions", Info},
		{"two dimensions", "DINT", "2 2", decorated(array("DINT", "2,2", element("0,0", "1")+element("0,1", "2")+element("1,0", "3")+element("1,1", "4"))), Given, "", Info},
		{"elements left out", "DINT", "2 2", decorated(array("DINT", "2,2", element("0,1", "2")+element("1,0", "3"))), Partial, "2 of 4 elements", Info},
		{"a huge array", "DINT", "2147483647", decorated(array("DINT", "2147483647", element("2147483646", "2"))), Partial, "1 of 2147483647", Info},
		{"no element", "DINT", "2", decorated(array("DINT", "2", "")), NotUnderstood, "0 of 2 elements", Info},
		{"element twice", "DINT", "2", decorated(array("DINT", "2", element("0", "1")+element("0", "1"))), NotUnderstood, "index", Info},
		{"element out of order", "DINT", "2", decorated(array("DINT", "2", element("1", "1")+element("0", "1"))), NotUnderstood, "index", Info},
		{"element outside", "DINT", "2", decorated(array("DINT", "2", element("0", "1")+element("2", "1"))), NotUnderstood, "index", Info},
		{"element with fewer indexes", "DINT", "2 2", decorated(array("DINT", "2,2", element("0", "1"))), NotUnderstood, "index", Info},
		{"index without brackets", "DINT", "2", decorated(array("DINT", "2", `<Element Index="0" Value="1"/>`)), NotUnderstood, "index", Info},
		{"another element in an array", "DINT", "2", decorated(array("DINT", "2", "<Other/>")), NotUnderstood, "not known", Info},
		{"element without a value", "DINT", "1", decorated(array("DINT", "1", `<Element Index="[0]"><Other/></Element>`)), NotUnderstood, "element 0: an array element without one value", Info},
		{"element out of range", "INT", "2", decorated(array("INT", "2", element("0", "1")+element("1", "194993"))), Partial, "element 1: a number outside", Warning},
		{"array of structures", "Pair", "1", decorated(array("Pair", "1", `<Element Index="[0]">`+structure("Pair", x+y)+`</Element>`)), Given, "", Info},
		{"whole structure", "Pair", "", decorated(structure("Pair", x+y)), Given, "", Info},
		{"member left out", "Pair", "", decorated(structure("Pair", x)), Partial, "the member Y is not given", Info},
		{"no member", "Pair", "", decorated(structure("Pair", "")), NotUnderstood, "the member X is not given", Info},
		{"member that is not read", "Motor", "", decorated(structure("Motor", speed+on+hours+start)), Partial, "Start: values of this data type", Info},
		{"member twice", "Pair", "", decorated(structure("Pair", x+x)), NotUnderstood, "given twice", Info},
		{"unknown member", "Pair", "", decorated(structure("Pair", x+`<DataValueMember Name="Z" DataType="DINT" Value="1"/>`)), NotUnderstood, "does not have", Warning},
		{"hidden member", "Motor", "", decorated(structure("Motor", `<DataValueMember Name="H" DataType="SINT" Value="1"/>`)), NotUnderstood, "does not have", Warning},
		{"another element in a structure", "Pair", "", decorated(structure("Pair", x+"<Other/>")), NotUnderstood, "not known", Info},
		{"number for a structure", "Pair", "", decorated(single("Pair", "1")), NotUnderstood, "not the structure", Warning},
		{"number for a string", "STRING", "", decorated(single("STRING", "1")), NotUnderstood, "not the string", Warning},
		{"predefined type", "TIMER", "", decorated(structure("TIMER", `<DataValueMember Name="PRE" DataType="DINT" Value="100"/>`)), Partial, "members may be missing", Info},
		{"unknown single type", "FOO", "", decorated(single("FOO", "1")), NotUnderstood, "does not describe", Info},
	} {
		more := ""
		if tc.dims != "" {
			more = `Dimensions="` + tc.dims + `"`
		}
		p, v := one(t, tc.typ, more, tc.data)
		if v.State != tc.state || !strings.Contains(v.Reason, tc.reason) || (v.Reason == "") != (tc.reason == "") {
			t.Errorf("%s: %v %q", tc.name, v.State, v.Reason)
		}
		if v.State == NotUnderstood && (len(v.Items) != 0 || v.Kind != KindNone) {
			t.Errorf("%s: something is left of the value: %+v", tc.name, v)
		}
		var found *Problem
		for i := range p.Problems {
			if p.Problems[i].Code == ProblemValue {
				found = &p.Problems[i]
			}
		}
		if open := v.State == Partial || v.State == NotUnderstood; open != (found != nil) || open && found.Severity != tc.severity {
			t.Errorf("%s: problem %+v", tc.name, found)
		}
	}
}

// A partial value keeps what is known, each with its own state.
func TestPartialValue(t *testing.T) {
	_, v := one(t, "Motor", "", decorated(structure("Motor", speed+on+hours+start)))
	s, _ := v.Member("speed")
	b, _ := v.Member("On")
	h, _ := v.Member("Hours")
	d, _ := v.Member("Start")
	if n, ok := s.Int(); !ok || n != 5 {
		t.Errorf("Speed %+v", s)
	}
	if on, ok := b.Bool(); !ok || !on {
		t.Errorf("On %+v", b)
	}
	if n, ok := h.Items[1].Value.Int(); h.State != Given || !ok || n != 2 {
		t.Errorf("Hours %+v", h)
	}
	if d.State != NotUnderstood {
		t.Errorf("Start %+v", d)
	}
	if _, ok := v.Member("H"); ok {
		t.Error("the hidden member is there")
	}
	if _, ok := s.Member("X"); ok {
		t.Error("a number has a member")
	}
	// The accessors of another kind, and of a value that is not given, say no.
	var zero Value
	for _, x := range []*Value{v, d, &zero} {
		_, a := x.Bool()
		_, b := x.Int()
		_, c := x.Uint()
		_, d := x.Real()
		_, e := x.Str()
		if a || b || c || d || e {
			t.Errorf("%+v has a single value", x)
		}
	}
}

// The value of a force is not the value of the tag, and is counted.
func TestForcesAreNoValues(t *testing.T) {
	p, v := one(t, "DINT", "", decorated(`<DataValue DataType="DINT" Value="3" ForceValue="9"/>`))
	if n, ok := v.Int(); !ok || n != 3 {
		t.Errorf("%+v", v)
	}
	if len(p.Skipped) != 1 || p.Skipped[0] != (Skipped{"@ForceValue", 1}) {
		t.Errorf("%v", p.Skipped)
	}
	p, v = one(t, "DINT", `Dimensions="1"`, decorated(array("DINT", "1", `<Element Index="[0]" Value="3" ForceValue="9"/>`)))
	if n, ok := v.Items[0].Value.Int(); !ok || n != 3 || len(p.Skipped) != 1 {
		t.Errorf("%+v %v", v, p.Skipped)
	}
}
