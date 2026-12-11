// SPDX-License-Identifier: MIT

package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func load(t *testing.T) (*Catalog, *Vendors) {
	t.Helper()
	var cat Catalog
	var vend Vendors
	for f, v := range map[string]any{"../../../cip/catalog.json": &cat, "../../../cip/vendors.json": &vend} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, v); err != nil {
			t.Fatal(err)
		}
	}
	return &cat, &vend
}

// TestCatalogValid: the catalog in the repository passes validation: every
// entry names a declared source.
func TestCatalogValid(t *testing.T) {
	cat, vend := load(t)
	if err := validate(cat, vend); err != nil {
		t.Fatal(err)
	}
}

// TestValidateSource: an entry without a source, or with one the catalog
// does not declare, fails validation, naming the table and the code.
func TestValidateSource(t *testing.T) {
	for _, c := range []struct{ source, want string }{
		{"", "generalStatus: 0x00 names no source"},
		{"nowhere", `generalStatus: 0x00: unknown source "nowhere"`},
	} {
		cat, vend := load(t)
		cat.GeneralStatus[0].Source = c.source
		err := validate(cat, vend)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("source %q: %v, want %q", c.source, err, c.want)
		}
	}
}

// TestDocSourceColumn: every table of CATALOG.md but the vendor list ends
// with the entry's source, one the catalog declares.
func TestDocSourceColumn(t *testing.T) {
	cat, vend := load(t)
	doc := string(genDoc(cat, vend))
	rows := 0
	for _, sec := range strings.Split(doc, "\n## ")[1:] {
		title, body, _ := strings.Cut(sec, "\n")
		lines := strings.Split(body, "\n")
		header := ""
		for _, l := range lines {
			if strings.HasPrefix(l, "| ") {
				header = l
				break
			}
		}
		if header == "" || !strings.Contains(title, "code") && !strings.Contains(title, "classes") && !strings.Contains(title, "services") && !strings.Contains(title, "types") {
			continue
		}
		if !strings.HasSuffix(header, "| Source |") {
			t.Errorf("%s: header %q has no Source column", title, header)
			continue
		}
		for _, l := range lines {
			if !strings.HasPrefix(l, "| 0x") && !strings.HasPrefix(l, "| `") && !strings.Contains(l, "| 0x") {
				continue
			}
			cells := strings.Split(strings.Trim(l, "| "), " | ")
			if _, ok := cat.Sources[cells[len(cells)-1]]; !ok {
				t.Errorf("%s: row %q ends with no declared source", title, l)
			}
			rows++
		}
	}
	if rows < 100 {
		t.Fatalf("%d rows with a source, want the whole catalog", rows)
	}
}
