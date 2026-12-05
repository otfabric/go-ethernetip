// SPDX-License-Identifier: MIT

package appframe

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

// TestInside: Inside is true in code Call called, at any depth, and false
// elsewhere, also on a goroutine that such code started.
func TestInside(t *testing.T) {
	if Inside() {
		t.Fatal("Inside outside Call")
	}
	var direct, nested, started bool
	Call(func() {
		direct = Inside()
		func() { nested = deeper(20) }()
		done := make(chan bool)
		go func() { done <- Inside() }()
		started = <-done
	})
	if !direct || !nested {
		t.Errorf("Inside in Call: direct %v, nested %v", direct, nested)
	}
	if started {
		t.Error("Inside on a goroutine that code in Call started")
	}
}

// deeper calls Inside n frames down.
func deeper(n int) bool {
	if n == 0 {
		return Inside()
	}
	return deeper(n - 1)
}

// TestInsideDeepStack: Inside finds Call below more frames than its first
// buffer holds.
func TestInsideDeepStack(t *testing.T) {
	var got bool
	Call(func() { got = deeper(200) })
	if !got {
		t.Fatal("Inside missed Call below 200 frames")
	}
}

// TestCallNotInlined pins the //go:noinline directive of Call: Inside
// compares frame entry addresses with Call's, which an inlined Call would
// not have.
func TestCallNotInlined(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "appframe.go", nil, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range f.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fd.Name.Name != "Call" || fd.Doc == nil {
			continue
		}
		for _, c := range fd.Doc.List {
			if c.Text == "//go:noinline" {
				return
			}
		}
	}
	t.Fatal("Call has no //go:noinline directive")
}
