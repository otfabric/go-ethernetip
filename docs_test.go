// SPDX-License-Identifier: MIT

package ethernetip_test

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// docVars are what the fragments in the documents take as given: the variables that the
// text around them names. A document, or one fragment of it ("file#n", from 1), has its
// own where a name means something else there.
var docVars = map[string]string{
	"": `ctx context.Context; c *client.Client; lc *logix.Client; srv *server.Server; file *os.File;
		p *l5x.Project; out, inputs []byte`,
	"README.md#8":      `f, older *os.File; before *logixsnapshot.Snapshot; sim *logixsim.Controller`,
	"README.md#9":      `before *logixsnapshot.Snapshot`,
	"docs/L5X.md":      `required, actual *l5x.Project; r *logixproject.Report; sim *logixsim.Controller; start, full []logix.TagWrite`,
	"docs/LOGIX.md#1":  `c *logix.Client`,
	"docs/SNAPSHOT.md": `f, older *os.File`,
}

const docImports = `"context"; "encoding/binary"; "fmt"; "log"; "os"; "time";
	"github.com/otfabric/go-ethernetip/cip"; "github.com/otfabric/go-ethernetip/client";
	"github.com/otfabric/go-ethernetip/eds"; "github.com/otfabric/go-ethernetip/l5x";
	"github.com/otfabric/go-ethernetip/logix"; "github.com/otfabric/go-ethernetip/logixproject";
	"github.com/otfabric/go-ethernetip/logixsim"; "github.com/otfabric/go-ethernetip/logixsnapshot";
	"github.com/otfabric/go-ethernetip/scanner"; "github.com/otfabric/go-ethernetip/server";
	plant "github.com/otfabric/go-ethernetip/logixproject/internal/sampleproject"`

// TestDocumentedCode type-checks every Go fragment of the README and of docs/ against the
// module as it is. docs/upgrading.md is left out: it shows what older versions had.
func TestDocumentedCode(t *testing.T) {
	fset := token.NewFileSet()
	imp := importer.ForCompiler(fset, "gc", exportData(t))
	files, err := filepath.Glob("docs/*.md")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, name := range append([]string{"README.md"}, files...) {
		name = filepath.ToSlash(name)
		if name == "docs/upgrading.md" {
			continue
		}
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		text := strings.ReplaceAll(string(b), "\r\n", "\n")
		for n := 1; ; n++ {
			start := strings.Index(text, "```go\n")
			if start < 0 {
				break
			}
			text = text[start+len("```go\n"):]
			end := strings.Index(text, "\n```")
			if end < 0 {
				t.Fatalf("%s: fragment %d has no end", name, n)
			}
			for _, e := range checkFragment(fset, imp, name, n, text[:end]) {
				t.Errorf("%s, Go fragment %d: %s", name, n, e)
			}
			text = text[end:]
			checked++
		}
	}
	if checked < 20 {
		t.Errorf("%d fragments found: is the search for them right?", checked)
	}
}

// exportData returns the lookup function of an importer: the compiler's export data of the
// packages that the fragments import, and of all that those import.
func exportData(t *testing.T) importer.Lookup {
	t.Helper()
	args := []string{"list", "-export", "-deps", "-f", "{{.ImportPath}}={{.Export}}"}
	for _, imp := range strings.Split(docImports, ";") {
		args = append(args, strings.Trim(imp[strings.Index(imp, `"`):], `"`))
	}
	out, err := exec.Command("go", args...).Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	files := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		path, file, _ := strings.Cut(strings.TrimSpace(line), "=")
		files[path] = file
	}
	return func(path string) (io.ReadCloser, error) { return os.Open(files[path]) }
}

// checkFragment returns what the compiler would say about one fragment, without what only
// its being a fragment causes: names, results and values that it does not use.
func checkFragment(fset *token.FileSet, imp types.Importer, name string, n int, code string) (errs []string) {
	id := fmt.Sprintf("%s#%d", name, n)
	var vars strings.Builder
	seen := map[string]bool{}
	for _, key := range []string{id, name, ""} { // the nearest first
		for _, decl := range strings.Split(docVars[key], ";") {
			if decl = strings.TrimSpace(decl); decl == "" {
				continue
			}
			list := strings.Split(decl, ",")
			last := strings.Fields(list[len(list)-1])
			typ := strings.Join(last[1:], " ")
			list[len(list)-1] = last[0]
			for _, v := range list {
				if v = strings.TrimSpace(v); !seen[v] {
					seen[v] = true
					fmt.Fprintf(&vars, "\tvar %s %s\n", v, typ)
				}
			}
		}
	}
	src := "package doc\nimport (" + docImports + ")\nfunc _() error {\n" + vars.String() + "{\n" +
		"//line " + id + ":1\n" + code + "\n}\nreturn nil }\n"
	f, err := parser.ParseFile(fset, id, src, parser.SkipObjectResolution)
	if err != nil {
		return []string{err.Error()}
	}
	conf := types.Config{Importer: imp, Error: func(err error) {
		msg := err.Error()
		for _, ok := range []string{"declared and not used", "and not used", "is not used"} {
			if strings.Contains(msg, ok) {
				return
			}
		}
		errs = append(errs, msg)
	}}
	_, _ = conf.Check("doc", fset, []*ast.File{f}, nil)
	return errs
}

// TestReferenceVersions compares the versions and the results that the README states with
// those of the last interop run (interop/results/matrix.json).
func TestReferenceVersions(t *testing.T) {
	var m struct {
		Images map[string]string `json:"images"`
		Rows   []struct{ Reference, Status string }
	}
	readJSON(t, "interop/results/matrix.json", &m)
	b, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	rows := map[string][]string{} // the first column of a table row, its other columns
	for _, line := range strings.Split(string(b), "\n") {
		if c := strings.Split(strings.Trim(strings.TrimSpace(line), "|"), "|"); strings.HasPrefix(line, "| ") {
			name, _, _ := strings.Cut(strings.TrimPrefix(strings.TrimSpace(c[0]), "["), "]")
			name, _, _ = strings.Cut(name, " (")
			rows[name] = append(rows[name], c[1:]...)
		}
	}
	// As the comparison has them: column 0 is this library.
	refs := []string{"opener", "eipscanner", "pycomm3", "cpppo", "libplctag", "gologix", "pylogix",
		"etherip", "eiprs", "nodeeip", "eeip", "lokieip", "cbsigma"}
	if len(refs) != len(m.Images) {
		t.Fatalf("%d references, %d in the matrix", len(refs), len(m.Images))
	}
	versions, results := rows["Version compared"], rows["Tested against go-ethernetip"]
	for i, ref := range refs {
		var img struct{ UpstreamVersion, UpstreamRevision string }
		if err := json.Unmarshal([]byte(m.Images[ref]), &img); err != nil {
			t.Fatal(err)
		}
		has := func(text string) bool {
			base, commits, _ := strings.Cut(img.UpstreamVersion, "-")
			return strings.Contains(text, img.UpstreamVersion) || strings.Contains(text, base+"+"+commits) ||
				len(img.UpstreamRevision) >= 7 && strings.Contains(text, img.UpstreamRevision[:7])
		}
		if !has(versions[i+1]) {
			t.Errorf("%s: version%sin the comparison, %s (%s) in the matrix", ref, versions[i+1], img.UpstreamVersion, img.UpstreamRevision)
		}
		pass := 0
		for _, r := range m.Rows {
			if r.Reference == ref && r.Status == "pass" {
				pass++
			}
		}
		if got := strings.TrimSpace(results[i+1]); got != fmt.Sprintf("%d pass", pass) {
			t.Errorf("%s: %s in the comparison, %d in the matrix", ref, got, pass)
		}
	}
	// The table of the interop tests, by the names of the projects.
	for name, ref := range map[string]string{"cpppo": "cpppo", "pycomm3": "pycomm3", "libplctag": "libplctag", "gologix": "gologix", "pylogix": "pylogix"} {
		var img struct{ UpstreamVersion string }
		if err := json.Unmarshal([]byte(m.Images[ref]), &img); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(strings.Join(rows[name], "|"), img.UpstreamVersion) {
			t.Errorf("the table of the interop tests has another version of %s than %s: %v", name, img.UpstreamVersion, rows[name])
		}
	}
}

func readJSON(t *testing.T, name string, v any) {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatal(err)
	}
}
