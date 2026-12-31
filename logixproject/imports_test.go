// SPDX-License-Identifier: MIT

package logixproject

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The reader of files and the client of a controller stay independent
// (ADR 0002, point 1): l5x imports no package of the module, and of the
// packages of the library only this one, logixsim and logixsnapshot import l5x.
// Nothing imports logixsim and logixsnapshot, and only logixsnapshot this one. The code generated from a project needs none of them.
func TestLayers(t *testing.T) {
	const module = "github.com/otfabric/go-ethernetip"
	users := 0
	err := filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); path != ".." && (strings.HasPrefix(n, ".") || n == "testdata" || n == "examples") {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		dir := filepath.ToSlash(filepath.Dir(path))
		for _, i := range f.Imports {
			name, err := strconv.Unquote(i.Path.Value)
			if err != nil {
				return err
			}
			if dir == "../l5x" && strings.HasPrefix(name, module) {
				t.Errorf("%s imports %s", path, name)
			}
			if name == module+"/l5x" {
				if users++; dir != "../logixproject" && dir != "../logixsim" && dir != "../logixsnapshot" && dir != "../internal/cmd/genproject" {
					t.Errorf("%s imports l5x", path)
				}
			}
			if name == module+"/logixsim" || name == module+"/logixsnapshot" {
				t.Errorf("%s imports %s", path, name)
			}
			if name == module+"/logixproject" && dir != "../logixsnapshot" && dir != "../internal/cmd/genproject" {
				t.Errorf("%s imports logixproject", path)
			}
		}
		return nil
	})
	if err != nil || users == 0 {
		t.Errorf("%v, %d files import l5x", err, users)
	}
}
