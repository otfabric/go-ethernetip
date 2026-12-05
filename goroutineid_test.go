// SPDX-License-Identifier: MIT

package ethernetip_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// TestNoGoroutineIdentity: no library code recognises its own goroutines
// by goroutine ID (an internal/goid package, or parsing runtime.Stack). A
// Close called from application code is recognised by the frame of
// internal/appframe.Call on the caller's stack, and otherwise bounded and
// counted.
func TestNoGoroutineIdentity(t *testing.T) {
	var uses []string
	fset := token.NewFileSet()
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "testdata", "testenv":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		for _, imp := range f.Imports {
			if p, _ := strconv.Unquote(imp.Path.Value); p == "github.com/otfabric/go-ethernetip/internal/goid" {
				uses = append(uses, fset.Position(imp.Pos()).String()+": imports internal/goid")
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if x, ok := sel.X.(*ast.Ident); ok {
				if (x.Name == "goid" && sel.Sel.Name == "ID") || (x.Name == "runtime" && sel.Sel.Name == "Stack") {
					uses = append(uses, fset.Position(sel.Pos()).String()+": "+x.Name+"."+sel.Sel.Name)
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(uses)
	if len(uses) > 0 {
		t.Errorf("library code recognises goroutines by goroutine ID (%d sites):\n%s", len(uses), strings.Join(uses, "\n"))
	}
}
