// SPDX-License-Identifier: MIT

package eds

import (
	"fmt"
	"strings"
	"testing"

	"github.com/otfabric/go-ethernetip/internal/testenv"
)

// The typed views and Validate take memory that grows with the file and not
// faster: per octet, no more than budgetPerOctet. What costs most is an entry
// of a few octets, which becomes a record and a place in two maps.
func TestViewsAllocationBudget(t *testing.T) {
	const budgetPerOctet = 128
	entries := func(n int, format string) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, format, i+1)
		}
		return b.String() + "\n"
	}
	for _, n := range []int{2000, 16000} {
		for name, src := range map[string]string{
			"parameters":  "[Params]\n" + entries(n, `Param%d=0,,,0,0xC6,1,"";`),
			"values":      "[Params]\n" + param("1", "0xC7", "2", `"n"`, "0, 2, 0") + entries(n/1000, "Enum%d=0,\"\""+strings.Repeat(",1,\"\"", 1000)+";"),
			"assemblies":  "[Assembly]\n" + entries(n, `Assem%d="",,1;`),
			"members":     "[Assembly]\n" + entries(n/1000, `Assem%d="",,125,0,,`+strings.Repeat(",1,", 1000)+";"),
			"connections": "[Connection Manager]\n" + entries(n, `Connection%d=2,0,,,,,,,,,,,"","","";`),
		} {
			file := mustParse(t, valid+src)
			for view, f := range map[string]func() error{
				"Params":      func() error { _, err := file.Params(); return err },
				"Assemblies":  func() error { _, err := file.Assemblies(); return err },
				"Connections": func() error { _, err := file.Connections(); return err },
				"Validate":    func() error { Validate(file); return nil },
			} {
				var err error
				got := testenv.PerCall(t, 2, func() { err = f() })
				if err != nil {
					t.Errorf("%s of %d %s: %v", view, n, name, err)
				}
				size := len(valid) + len(src)
				t.Logf("%7d octets of %-11s %-11s %5.1f per octet", size, name, view, float64(got.Octets)/float64(size))
				if got.Octets > budgetPerOctet*uint64(size)+64<<10 {
					t.Errorf("%s: %d octets allocated for a file of %d with %s", view, got.Octets, size, name)
				}
			}
		}
	}
}
