// SPDX-License-Identifier: MIT

package l5x

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"math"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The exports of Studio 5000 are read, and what they are and leave open is as
// recorded in testdata/l5x/README.md.
func TestExports(t *testing.T) {
	for _, tc := range []struct {
		file, target, software, processor, revision string
		complete                                    bool
		types, tags, programs                       int
		problems                                    map[string]int
	}{
		{demo, "Controller", "35.00", "1756-L85E", "35.11", true, 2, 12, 1, map[string]int{}},
		{export34, "Controller", "34.01", "1756-L85E", "34.11", true, 1, 21, 1, map[string]int{
			ProblemType: 6, ProblemAlias: 1, ProblemValue: 11,
		}},
		{export35, "Program", "35.00", "", "", false, 6, 12, 1, map[string]int{ProblemType: 5, ProblemValue: 8}},
		{export36, "Controller", "36.00", "1756-L85E", "36.11", true, 1, 20, 4, map[string]int{}},
	} {
		p := readFile(t, tc.file)
		raw, err := os.ReadFile(tc.file)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		if p.Source.SHA256 != hex.EncodeToString(sum[:]) || p.Source.Size != int64(len(raw)) {
			t.Errorf("%s: source %+v", tc.file, p.Source)
		}
		got := map[string]int{}
		for _, x := range p.Problems {
			got[x.Code]++
			if x.Severity != Info {
				t.Errorf("%s: %+v", tc.file, x)
			}
		}
		if p.TargetType != tc.target || p.SoftwareRevision != tc.software || p.Complete() != tc.complete ||
			p.Controller.Processor != tc.processor || p.Controller.Revision != tc.revision ||
			len(p.Types) != tc.types || len(p.Tags) != tc.tags || len(p.Programs) != tc.programs ||
			!reflect.DeepEqual(got, tc.problems) {
			t.Errorf("%s: %s %s %v %+v, %d types, %d tags, %d programs, problems %v",
				tc.file, p.TargetType, p.SoftwareRevision, p.Complete(), p.Controller, len(p.Types), len(p.Tags), len(p.Programs), got)
		}
		if len(p.Excluded) != 0 {
			t.Errorf("%s: excluded %v", tc.file, p.Excluded)
		}
	}
}

// An export of a program says which of its components are the target and
// which are context.
func TestExportOfProgram(t *testing.T) {
	p := readFile(t, export35)
	if p.Controller.Use != UseContext || p.Types[0].Use != UseContext || p.Tags[0].Use != UseContext {
		t.Errorf("controller %v, type %v, tag %v", p.Controller.Use, p.Types[0].Use, p.Tags[0].Use)
	}
	if pr, ok := p.Program("GOLOGIX_tests"); !ok || pr.Use != UseTarget || pr.Tags[0].Use != UseTarget {
		t.Errorf("program %+v", pr)
	}
	ty, ok := p.Type("testudt2")
	if !ok || ty.Name != "TestUDT2" {
		t.Fatal("no type TestUDT2")
	}
	host, _ := ty.Member("ZZZZZZZZZZTestUDT21")
	flag, _ := ty.Member("flag2")
	if !host.Hidden || flag.Hidden || flag.Host != host.Name || flag.Bit != 1 || flag.Type != "BIT" {
		t.Errorf("host %+v, bit %+v", host, flag)
	}
}

// What the export of version 34 has and the others do not: restricted
// access, a constant, parameters of a program and an Add-On Instruction.
func TestExportDeclarations(t *testing.T) {
	p := readFile(t, export34)
	for name, want := range map[string]Access{"NoAccess": AccessNone, "ReadOnly": AccessReadOnly, "DINT": AccessReadWrite} {
		if got := tag(t, p, "", name).Access; got != want {
			t.Errorf("%s: %v, want %v", name, got, want)
		}
	}
	if c := tag(t, p, "", "Constant"); c.Constant != Yes {
		t.Errorf("Constant: %v", c.Constant)
	}
	usages := map[Usage]int{}
	for _, x := range p.Programs[0].Tags {
		usages[x.Usage]++
	}
	if want := map[Usage]int{UsageNone: 9, UsageInput: 1, UsageOutput: 1, UsagePublic: 1}; !reflect.DeepEqual(usages, want) {
		t.Errorf("usages %v", usages)
	}
	if len(p.Instructions) != 1 || p.Instructions[0].Name != "AddOnInstruction" || p.TypeKind("addoninstruction") != TypeInstruction {
		t.Errorf("instructions %v", p.Instructions)
	}
	a := tag(t, p, "", "AliasTag5000String32")
	if a.Kind != TagAlias || a.Constant != Unknown || a.Target != nil {
		t.Errorf("alias %+v", a)
	}
}

// Studio 5000 writes a value a second time, in the form L5K. Every value that
// is read from the decorated form is the one in that form, which is parsed
// here by itself and knows nothing of the package.
func TestValuesAgreeWithL5K(t *testing.T) {
	for file, want := range map[string]int{export34: 21, export35: 60, export36: 33} {
		p := readFile(t, file)
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		type xmlTag struct {
			Name string `xml:",attr"`
			Data []struct {
				Format string `xml:",attr"`
				Text   string `xml:",chardata"`
			}
		}
		var doc struct {
			Controller struct {
				Tags     []xmlTag `xml:"Tags>Tag"`
				Programs []struct {
					Name string   `xml:",attr"`
					Tags []xmlTag `xml:"Tags>Tag"`
				} `xml:"Programs>Program"`
			}
		}
		if err := xml.Unmarshal([]byte(strings.TrimPrefix(string(raw), "\uFEFF")), &doc); err != nil {
			t.Fatal(err)
		}
		n := 0
		compare := func(program string, ts []xmlTag) {
			for _, x := range ts {
				v := &tag(t, p, program, x.Name).Value
				for _, d := range x.Data {
					if d.Format != "L5K" || v.State != Given {
						continue
					}
					l5k := l5kList(strings.TrimSpace(d.Text))
					flat, ok := flatten(p, v)
					if !ok {
						continue // a structure with bits: its hosts are not values
					}
					n++
					if !slices.EqualFunc(flat, l5k, sameNumber) {
						t.Errorf("%s: %s: %v, L5K has %v", file, x.Name, flat, l5k)
					}
				}
			}
		}
		compare("", doc.Controller.Tags)
		for _, pr := range doc.Controller.Programs {
			compare(pr.Name, pr.Tags)
		}
		if n != want {
			t.Errorf("%s: %d values compared, want %d", file, n, want)
		}
	}
}

// l5kList splits "[1,[2,'a,b']]" into 1, 2 and 'a,b' and leaves out the
// binary base of BOOL arrays.
func l5kList(s string) []string {
	var out []string
	cur, quoted := "", false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quoted && c == '$':
			cur += s[i : i+2]
			i++
		case c == '\'':
			quoted = !quoted
			cur += "'"
		case !quoted && strings.IndexByte("[], \t\r\n", c) >= 0:
			if cur != "" {
				out = append(out, cur)
			}
			cur = ""
		default:
			cur += string(c)
		}
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}

// flatten writes a value as the L5K form does.
func flatten(p *Project, v *Value) ([]string, bool) {
	switch v.Kind {
	case KindString:
		capacity := stringLength
		if ty, ok := p.Type(v.Type); ok {
			capacity = ty.Members[1].Dimension
		}
		text := v.Text + strings.Repeat("\x00", capacity-len(v.Text))
		return []string{strconv.Itoa(len(v.Text)), "'" + text + "'"}, true
	case KindArray, KindStructure:
		var out []string
		for i := range v.Items {
			it := &v.Items[i]
			if v.Kind == KindStructure && it.Value.Kind == KindBool {
				return nil, false
			}
			f, ok := flatten(p, &it.Value)
			if !ok {
				return nil, false
			}
			out = append(out, f...)
		}
		return out, true
	default:
		return []string{number(v)}, true
	}
}

func number(v *Value) string {
	if b, ok := v.Bool(); ok {
		return map[bool]string{false: "0", true: "1"}[b]
	}
	if n, ok := v.Int(); ok {
		return strconv.FormatInt(n, 10)
	}
	if n, ok := v.Uint(); ok {
		return strconv.FormatUint(n, 10)
	}
	f, _ := v.Real()
	return fmt.Sprintf("%.8e", f)
}

func sameNumber(got, l5k string) bool {
	if strings.HasPrefix(l5k, "'") {
		s, ok := unquote(l5k)
		return ok && got == "'"+s+"'"
	}
	l5k = strings.TrimPrefix(l5k, "2#")
	if got == l5k {
		return true
	}
	a, err1 := strconv.ParseFloat(got, 64)
	b, err2 := strconv.ParseFloat(l5k, 64)
	return err1 == nil && err2 == nil && math.Abs(a-b) <= 1e-7*math.Abs(b)
}
