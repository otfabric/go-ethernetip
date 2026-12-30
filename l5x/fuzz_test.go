// SPDX-License-Identifier: MIT

package l5x

import (
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
)

// Whatever the file is, Parse gives a project that keeps what the package
// promises, or one of its errors.
func FuzzParse(f *testing.F) {
	for _, name := range []string{demo, export34} {
		b, err := os.ReadFile(name)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(string(b))
	}
	for _, s := range []string{
		"", "\uFEFF", fileStart, fileStart + fileEnd, "<!DOCTYPE a>",
		fileStart + types(motorType) + tags(baseTag("A", "Motor", "", decorated(structure("Motor", speed+on+hours+start)))) + fileEnd,
		fileStart + tags(baseTag("A", "INT", `Dimensions="2 2"`, decorated(array("INT", "2,2", element("0,1", "16#ff_ff")+element("1,1", "'$01A'"))))) + fileEnd,
		fileStart + tags(aliasTag("A", "B.1")+aliasTag("B", "C[0]")+baseTag("C", "DINT", `Dimensions="1"`, "")) + fileEnd,
		fileStart + tags(baseTag("S", "STRING", "", text("5", "'$t$$$01a$''"))) + fileEnd,
		fileStart + `<Programs><Program Name="M">` + tags(baseTag("A", "TIMER", "", decorated(structure("TIMER", speed)))+aliasTag("B", "A.Speed")) + `</Program></Programs>` + fileEnd,
		fileStart + tags(baseTag("R", "REAL", "", `<Data Format="L5K">1</Data>`+decorated(single("REAL", "-1.5e-010")))) + fileEnd,
		fileStart + tags(baseTag("A", "DINT", "", "")+baseTag("B", "DINT", `Class="Safety"`, "")) + `<Programs><Program Name="M">` + tags(baseTag("B", "DINT", `Usage="InOut"`, "")+aliasTag("C", "B")) + `</Program></Programs>` + fileEnd,
	} {
		f.Add(s)
	}
	limits := WithLimits(Limits{FileSize: 1 << 20, Nesting: 8, AliasDepth: 4})
	f.Fuzz(func(t *testing.T, s string) {
		p, err := Parse(strings.NewReader(s), limits)
		if err != nil {
			var e *Error
			if p != nil || !errors.As(err, &e) || e.Err != ErrSyntax && e.Err != ErrUnsupported && e.Err != ErrInvalid && e.Err != ErrLimit {
				t.Fatalf("%v, %v", p, err)
			}
			return
		}
		again, err := Parse(strings.NewReader(s), limits)
		if err != nil || !reflect.DeepEqual(p.Problems, again.Problems) || !reflect.DeepEqual(p.Skipped, again.Skipped) || p.Source != again.Source {
			t.Fatalf("a second time: %v", err)
		}
		checkTags(t, p, "", p.Tags)
		for i := range p.Programs {
			checkTags(t, p, p.Programs[i].Name, p.Programs[i].Tags)
		}
	})
}

func checkTags(t *testing.T, p *Project, program string, ts []Tag) {
	noted := map[string]bool{}
	for _, x := range p.Problems {
		noted[x.Code+" "+x.Where] = true
	}
	for i := range ts {
		x := &ts[i]
		where := scoped(program, x.Name)
		r, err := p.Lookup(program, x.Name)
		if x.Kind == TagAlias {
			if (x.Target == nil) != (err != nil) || (x.Target == nil) != noted[ProblemAlias+" "+where] {
				t.Fatalf("%s: target %+v, %v", where, x.Target, err)
			}
			if x.Target != nil && (x.Target.Tag.Kind == TagAlias || !reflect.DeepEqual(*x.Target, r)) {
				t.Fatalf("%s: %+v, looked up %+v", where, x.Target, r)
			}
		} else {
			if err != nil || r.Tag != x || r.Name() != where {
				t.Fatalf("%s: %+v, %v", where, r, err)
			}
			if open := x.Value.State == Partial || x.Value.State == NotUnderstood; open != noted[ProblemValue+" "+where] {
				t.Fatalf("%s: value %v without a problem, or the reverse", where, x.Value.State)
			}
			checkValue(t, p, &x.Value, x.Type, x.Dims)
		}
		if err == nil && r.Writable() && (!x.Usage.stores(program) || !r.Tag.Usage.stores(r.Program)) {
			t.Fatalf("%s: writable with the usage %q: %+v", where, x.Usage, r)
		}
		if _, ok := p.excluded[fold(where)]; ok {
			t.Fatalf("%s: both there and left out", where)
		}
		if err == nil && r.Writable() && (x.Access != AccessReadWrite || r.Tag.Access != AccessReadWrite || r.Tag.Constant != No) {
			t.Fatalf("%s: writable without the access: %+v", where, r)
		}
	}
}

// checkValue: a value that is Given is there as a whole and fits its
// declaration; one that is not has nothing that could pass for it.
func checkValue(t *testing.T, p *Project, v *Value, typ string, dims []int) {
	if v.State == NotGiven || v.State == NotUnderstood {
		if v.Kind != KindNone || len(v.Items) != 0 || (v.State == NotUnderstood) != (v.Reason != "") {
			t.Fatalf("%+v", v)
		}
		return
	}
	switch {
	case dims != nil:
		if v.Kind != KindArray || v.State == Given && len(v.Items) != product(dims) {
			t.Fatalf("array of %v: %+v", dims, v)
		}
	case p.TypeKind(typ) == TypeUser:
		ty, _ := p.Type(typ)
		for i := range ty.Members {
			m := &ty.Members[i]
			it, ok := v.Member(m.Name)
			if ok && m.Hidden || !ok && !m.Hidden && v.State == Given {
				t.Fatalf("member %s: %+v", m.Name, v)
			}
			if ok {
				checkValue(t, p, it, m.Type, m.dims())
			}
		}
	}
	for i := range v.Items {
		if v.State == Given && v.Items[i].Value.State != Given {
			t.Fatalf("given with an item that is not: %+v", v)
		}
		if v.Kind == KindArray {
			checkValue(t, p, &v.Items[i].Value, typ, nil)
		}
	}
}
