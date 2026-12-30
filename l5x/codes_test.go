// SPDX-License-Identifier: MIT

package l5x

import (
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// constants returns the values of the string constants of a file whose names
// start with prefix, sorted.
func constants(t *testing.T, file, prefix string) []string {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	ast.Inspect(f, func(n ast.Node) bool {
		if v, ok := n.(*ast.ValueSpec); ok && strings.HasPrefix(v.Names[0].Name, prefix) && len(v.Values) == 1 {
			if lit, ok := v.Values[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
				s, err := strconv.Unquote(lit.Value)
				if err != nil {
					t.Fatal(err)
				}
				out = append(out, s)
			}
		}
		return true
	})
	slices.Sort(out)
	return out
}

// The inventories have every constant, sorted.
func TestCodes(t *testing.T) {
	var problems []string
	for _, c := range ProblemCodes() {
		problems = append(problems, c.Code)
		p := Problem{Code: c.Code}
		if want := c.Code != ProblemRevision && c.Code != ProblemValue; c.Unresolved != want || p.Unresolved() != want {
			t.Errorf("%s: unresolved %t, %t", c.Code, c.Unresolved, p.Unresolved())
		}
	}
	if want := constants(t, "l5x.go", "Problem"); !slices.Equal(problems, want) || len(want) == 0 {
		t.Errorf("problems %v, want %v", problems, want)
	}
	if want := constants(t, "l5x.go", "Excluded"); !slices.Equal(ExclusionCodes(), want) || len(want) == 0 {
		t.Errorf("exclusions %v, want %v", ExclusionCodes(), want)
	}
	if p := (Problem{Code: "of a later version"}); !p.Unresolved() {
		t.Error("a code that is not known leaves nothing open")
	}
}

// A type that is not described is named apart from the message, once.
func TestProblemType(t *testing.T) {
	tagOf := func(name, typ string) string {
		return `<Tag Name="` + name + `" TagType="Base" DataType="` + typ + `" ExternalAccess="Read/Write" Constant="false"/>`
	}
	p := project(t, `<Tags>`+tagOf("A", "TIMER")+tagOf("B", "timer")+tagOf("C", "Mine")+`</Tags>`)
	var got []string
	for _, x := range p.Problems {
		if x.Code == ProblemType {
			got = append(got, x.Type+" "+x.Where)
		} else if x.Type != "" {
			t.Errorf("%s has the type %q", x.Code, x.Type)
		}
	}
	if want := []string{"TIMER A", "Mine C"}; !slices.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
}
