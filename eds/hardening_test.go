// SPDX-License-Identifier: MIT

package eds

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/otfabric/go-ethernetip/cip"
)

// A connection's RPI is the default of its parameter; connections with the
// same RPI share one.
func TestBuildRPI(t *testing.T) {
	s := buildSpec()
	c := s.Connections[0]
	s.Connections = nil
	for _, d := range []time.Duration{50 * time.Millisecond, 0, 50 * time.Millisecond, 500 * time.Microsecond, 10 * time.Millisecond, time.Hour} {
		c.RPI = d
		s.Connections = append(s.Connections, c)
	}
	f, err := Build(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, is := range Validate(f) {
		t.Errorf("%s", is)
	}
	ps, err := f.Params()
	if err != nil {
		t.Fatal(err)
	}
	def := map[string]string{}
	for _, p := range ps {
		def[fmt.Sprintf("Param%d", p.Number)] = p.Default
	}
	cs, err := f.Connections()
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range cs {
		if c.OTRPI != c.TORPI {
			t.Errorf("RPIs %q and %q", c.OTRPI, c.TORPI)
		}
		got = append(got, def[c.OTRPI])
	}
	if want := []string{"50000", "10000", "50000", "500", "10000", "3600000000"}; !reflect.DeepEqual(got, want) || len(ps) != 4 {
		t.Errorf("%d parameters, RPIs %v, want %v", len(ps), got, want)
	}
	for _, d := range []time.Duration{-time.Millisecond, 1500, time.Hour + time.Microsecond, 999} {
		s.Connections[0].RPI = d
		if _, err := Build(s); err == nil || !strings.Contains(err.Error(), "RPI") {
			t.Errorf("RPI %v: %v", d, err)
		}
	}
}

// Build refuses what its own typed views cannot read.
func TestBuildRefusesAssemblies(t *testing.T) {
	s := buildSpec()
	s.Assemblies[0].Size = MaxAssemblySize + 1
	if _, err := Build(s); err == nil {
		t.Error("an assembly above MaxAssemblySize")
	}
	s = buildSpec()
	s.Assemblies[1].Instance = s.Assemblies[0].Instance
	if _, err := Build(s); err == nil {
		t.Error("an assembly twice")
	}
}

// A leading zero is no octal number, and Go's other notations are none.
func TestNumbersAreDecimalOrHex(t *testing.T) {
	f := mustParse(t, "[Device]\nVendCode=010;ProdType=0x0C;ProdCode=3;MajRev=01;MinRev=08;ProdName=\"x\";\n")
	d, err := f.Device()
	if err != nil || d.VendorID != 10 || d.DeviceType != 12 || d.Revision != (cip.Revision{Major: 1, Minor: 8}) {
		t.Errorf("%+v, %v", d, err)
	}
	for _, v := range []string{"0b11", "0o17", "1_0"} {
		f := mustParse(t, "[Device]\nVendCode=1;ProdType=12;ProdCode="+v+";MajRev=1;MinRev=1;ProdName=\"x\";\n")
		if d, err := f.Device(); err == nil {
			t.Errorf("ProdCode %s = %d", v, d.ProductCode)
		}
	}
	for v, want := range map[string]string{"010": "10", "0x10": "16", "-010": "-10", "0xFFFF": "-1"} {
		if got, ok := literal(v, "int16"); !ok || got != want {
			t.Errorf("literal(%s) = %s, %v, want %s", v, got, ok, want)
		}
	}
	for _, v := range []string{"0b11", "1_0", "0x1_0", "0x10000"} {
		if got, ok := literal(v, "int16"); ok {
			t.Errorf("literal(%s) = %s", v, got)
		}
	}
	for _, v := range []string{"nan", "inf", "-Inf"} {
		if x, err := parseNumber(v); err == nil {
			t.Errorf("number(%s) = %v", v, x)
		}
	}
}

// A number that was read as octal before gets a warning with both values; one
// with the same value in both, or none in octal, does not.
func TestOctalLookingNumbers(t *testing.T) {
	src := "[Device]\nVendCode=010;ProdType=012;ProdCode=08;MajRev=01;MinRev=0x10;ProdName=\"0100\";\n"
	var got []string
	for _, i := range Validate(mustParse(t, src)) {
		if strings.Contains(i.Message, "octal") {
			if i.Severity != Warning {
				t.Errorf("%v is no warning", i)
			}
			got = append(got, i.Message)
		}
	}
	want := []string{"VendCode: 010 is read as the decimal 10, not as the octal 8", "ProdType: 012 is read as the decimal 12, not as the octal 10"}
	if !slices.Equal(got, want) {
		t.Errorf("%q, want %q", got, want)
	}
}

// The typed views read the first section of a name: a second one is an
// error of the file.
func TestRepeatedSection(t *testing.T) {
	src := valid + "[Params]\n" + param("1", "0xC6", "1", `"a"`, "0, 1, 1") + "[params]\n" + param("2", "0xC6", "1", `"b"`, "0, 1, 1")
	n := 0
	for _, i := range Validate(mustParse(t, src)) {
		if i.Severity == Error && strings.Contains(i.Message, "the section repeats that of line") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d issues about the repeated section", n)
	}
}

// A hex value of a signed type is its two's complement, in an EnumN entry
// as in the limits.
func TestSignedHexEnum(t *testing.T) {
	src := valid + "[Params]\n" + param("1", "0xC2", "1", `"Mode"`, "0xFF, 1, 0") + "\tEnum1 = 0xFF, \"Off\", 0x7F, \"Top\", 1, \"On\";\n" +
		param("2", "0xC6", "1", `"Raw"`, "0, 0xFF, 0") + "\tEnum2 = 0xFF, \"All\";\n"
	f := mustParse(t, src)
	ps, err := f.Params()
	if err != nil {
		t.Fatal(err)
	}
	if want := []EnumValue{{-1, "Off"}, {127, "Top"}, {1, "On"}}; !reflect.DeepEqual(ps[0].Enum, want) {
		t.Errorf("signed: %v", ps[0].Enum)
	}
	if want := []EnumValue{{255, "All"}}; !reflect.DeepEqual(ps[1].Enum, want) {
		t.Errorf("unsigned: %v", ps[1].Enum)
	}
	b, err := GenerateGo(f, GenerateOptions{})
	if err != nil || !strings.Contains(string(b), "Off") {
		t.Errorf("the generated code has no Off: %v", err)
	}
}

// Members of one name get suffixes in linear time, and distinct names.
func TestLayoutNames(t *testing.T) {
	g := &gen{params: map[int]Param{1: {Number: 1, Name: "a", Type: cip.TypeUSINT}, 2: {Number: 2, Name: "a2", Type: cip.TypeUSINT}}}
	names := func(refs ...string) (out []string) {
		var a Assembly
		for _, r := range refs {
			a.Members = append(a.Members, AssemblyMember{8, r})
		}
		fs, _, ok := g.layout(a)
		if !ok {
			t.Fatal("no layout")
		}
		for _, f := range fs {
			out = append(out, f.name)
		}
		return out
	}
	if got, want := names("Param1", "Param2", "Param1", "Param2", "Param1"), []string{"A", "A2", "A3", "A22", "A4"}; !reflect.DeepEqual(got, want) {
		t.Errorf("names %v, want %v", got, want)
	}
	refs := make([]string, MaxAssemblySize)
	for i := range refs {
		refs[i] = "Param1"
	}
	seen := map[string]bool{}
	for _, n := range names(refs...) {
		seen[n] = true
	}
	if len(seen) != len(refs) {
		t.Errorf("%d names for %d members", len(seen), len(refs))
	}
}

// Every error of a typed view, of Build and of a path matches ErrInvalid;
// one of the syntax does not.
func TestErrInvalid(t *testing.T) {
	bad := mustParse(t, "[Device]\nVendCode=x;\n[Params]\nParam1=0,,,x;\n[Assembly]\nAssem1=\"a\",\"zz\",1;\n[Connection Manager]\nConnection1=x;\n")
	_, device := bad.Device()
	_, params := bad.Params()
	_, assemblies := bad.Assemblies()
	_, connections := bad.Connections()
	_, path := ParseEPATH("zz")
	_, build := Build(Spec{Assemblies: []SpecAssembly{{}}})
	_, code := GenerateGo(bad, GenerateOptions{Package: "1"})
	for name, err := range map[string]error{"Device": device, "Params": params, "Assemblies": assemblies, "Connections": connections,
		"ParseEPATH": path, "Build": build, "GenerateGo": code} {
		if !errors.Is(err, ErrInvalid) || errors.Is(err, ErrSyntax) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := ParseString("[Device"); !errors.Is(err, ErrSyntax) || errors.Is(err, ErrInvalid) {
		t.Errorf("syntax: %v", err)
	}
}
