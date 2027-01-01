// SPDX-License-Identifier: MIT

package l5x

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// The default of a limit holds at its value and fails one above it. The ones
// that take a file of tens of megabytes (FileSize, Values, Text) are tested
// with smaller values in TestLimits only.
func TestDefaultLimits(t *testing.T) {
	d := DefaultLimits()
	repeated := func(n int, f func(i int) string) string {
		var b strings.Builder
		for i := range n {
			b.WriteString(f(i))
		}
		return b.String()
	}
	attributes := func(n int) string {
		return "<A" + repeated(n, func(i int) string { return fmt.Sprintf(` a%d=""`, i) }) + "/>"
	}
	name := func(n int) string { return tags(baseTag(strings.Repeat("N", n), "DINT", "", "")) }
	for _, tc := range []struct {
		name  string
		limit int
		large bool
		file  func(n int) string
	}{
		{"attributes", maxAttributes, false, attributes},
		{"depth", d.Depth, false, func(n int) string { return strings.Repeat("<A>", n-2) + strings.Repeat("</A>", n-2) }},
		{"name", d.NameLength, false, name},
		{"nesting", d.Nesting, false, func(n int) string {
			return types(repeated(n, func(i int) string {
				if i == 0 {
					return dataType("T0", memberOf("M", "DINT", ""))
				}
				return dataType(fmt.Sprintf("T%d", i), memberOf("M", fmt.Sprintf("T%d", i-1), ""))
			}))
		}},
		{"aliases", d.AliasDepth, false, func(n int) string {
			return tags(baseTag("A0", "DINT", "", "") + repeated(n, func(i int) string { return aliasTag(fmt.Sprintf("A%d", i+1), fmt.Sprintf("A%d", i)) }))
		}},
		{"programs", d.Components, false, func(n int) string {
			return "<Programs>" + repeated(n, func(i int) string { return fmt.Sprintf(`<Program Name="P%d"/>`, i) }) + "</Programs>"
		}},
		{"types", d.Types, false, func(n int) string {
			return types(repeated(n, func(i int) string { return fmt.Sprintf(`<DataType Name="T%d"/>`, i) }))
		}},
		{"members", d.Members, true, func(n int) string {
			return types(dataType("T", repeated(n, func(i int) string { return fmt.Sprintf(`<Member Name="M%d" DataType="X"/>`, i) })))
		}},
		{"tags", d.Tags, true, func(n int) string {
			return tags(repeated(n, func(i int) string { return fmt.Sprintf(`<Tag Name="T%d"/>`, i) }))
		}},
	} {
		if tc.large && testing.Short() {
			continue
		}
		if _, err := Parse(strings.NewReader(fileStart + tc.file(tc.limit) + fileEnd)); err != nil {
			t.Errorf("%s: %d: %v", tc.name, tc.limit, err)
		}
		if p, err := Parse(strings.NewReader(fileStart + tc.file(tc.limit+1) + fileEnd)); !errors.Is(err, ErrLimit) || p != nil {
			t.Errorf("%s: %d: %v, want ErrLimit", tc.name, tc.limit+1, err)
		}
	}
}
