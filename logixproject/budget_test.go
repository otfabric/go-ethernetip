// SPDX-License-Identifier: MIT

package logixproject

import (
	"fmt"
	"strings"
	"testing"

	"github.com/otfabric/go-ethernetip/internal/testenv"
)

// A comparison and a fingerprint take memory that grows with the project and
// not faster, also where types of long names are nested as deep as they may
// be: what a tag says of its type is not repeated for each level.
func TestCompareAllocationBudget(t *testing.T) {
	const budgetPerOctet, depth = 64, 32
	long := strings.Repeat("x", 500)
	types := func(leaf string) string {
		var b strings.Builder
		for i := range depth {
			typ := fmt.Sprintf("T%d_%s", i+1, long)
			if i == depth-1 {
				typ = leaf
			}
			name := "T"
			if i > 0 {
				name = fmt.Sprintf("T%d_%s", i, long)
			}
			b.WriteString(typeOf(name, memberOf(fmt.Sprintf("M%d_%s", i, long), typ, "")))
		}
		return "<DataTypes>" + b.String() + "</DataTypes>"
	}
	for _, n := range []int{500, 4000} {
		var tags strings.Builder
		for i := range n {
			tags.WriteString(tagOf(fmt.Sprintf("A%d", i), "T", ""))
		}
		content := func(leaf string) string { return types(leaf) + "<Tags>" + tags.String() + "</Tags>" }
		a, b := project(t, content("DINT")), project(t, content("INT"))
		size := len(content("DINT"))
		for name, f := range map[string]func(){
			"Compare with itself":  func() { Compare(a, a) },
			"Compare with another": func() { Compare(a, b) },
			"Fingerprint":          func() { Fingerprint(a) },
		} {
			got := testenv.PerCall(t, 2, f)
			t.Logf("%7d octets, %-20s %5.1f per octet", size, name, float64(got.Octets)/float64(size))
			if got.Octets > budgetPerOctet*uint64(size)+64<<10 {
				t.Errorf("%s: %d octets allocated for a project of %d", name, got.Octets, size)
			}
		}
	}
}
