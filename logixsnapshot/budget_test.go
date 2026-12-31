// SPDX-License-Identifier: MIT

package logixsnapshot

import (
	"fmt"
	"strings"
	"testing"

	"github.com/otfabric/go-ethernetip/internal/testenv"
)

// The memory a file takes grows with its size and not faster, whatever it is
// made of. What costs most is a value of a few octets, which is written again
// at its depth to see that it has the one form.
func TestParseAllocationBudget(t *testing.T) {
	const budgetPerOctet = 192
	types := func(n int) string {
		return repeat(n-1, func(i int) string { return fmt.Sprintf(`{"name":"Y%06d","members":[]}`, i) }) +
			`,{"name":"Z","members":[` + repeat(n-1, func(i int) string { return fmt.Sprintf(`{"name":"M%06d","type":"Y%06d"}`, i, i) }) + `]}`
	}
	members := func(n int) string {
		return `{"name":"Y","members":[` + repeat(n, func(i int) string { return fmt.Sprintf(`{"name":"M%06d","type":"INT"}`, i) }) + `]}`
	}
	made := func(typ string) string { return minimalTag("T", `"type": "`+typ+`", `, `{"$unreadable":"size"}`) }
	list := func(typ, value string, n int) string {
		return minimalTag("T", fmt.Sprintf(`"type": "%s", "dims": [%d], `, typ, n), "["+repeat(n, func(int) string { return value })+"]")
	}
	for name, file := range map[string]string{
		"numbers":          minimal("", list("SINT", "0", 50000)),
		"texts":            minimal("", list("STRING", `""`, 50000)),
		"escapes":          minimal("", list("STRING", `"`+strings.Repeat("$01", 82)+`"`, 2000)),
		"empty structures": minimal(`{"name":"Y","members":[]}`, list("Y", "{}", 50000)),
		"nested":           minimal(chain(maxNesting), list("Y031", `{"$unreadable":"size"}`, 20000)),
		"types":            minimal(types(MaxTypes), made("Z")),
		"members":          minimal(members(20000), made("Y")),
		"tags":             minimal("", repeat(MaxTags, func(i int) string { return minimalTag(fmt.Sprintf("T%06d", i), `"type": "DINT", `, "0") })),
	} {
		var err error
		got := testenv.PerCall(t, 2, func() { _, err = Parse(strings.NewReader(file)) })
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
		t.Logf("%7d octets of %-20s %5.1f per octet", len(file), name, float64(got.Octets)/float64(len(file)))
		if got.Octets > budgetPerOctet*uint64(len(file))+64<<10 {
			t.Errorf("%s: %d octets allocated for a file of %d", name, got.Octets, len(file))
		}
	}
	// Nothing is allocated for what a file only states.
	small, large := minimal("", minimalTag("T", `"type": "DINT", "dims": [1000001], `, "[0]")), minimal("", minimalTag("T", `"type": "DINT", "dims": [2147483647], `, "[0]"))
	measure := func(file string) uint64 {
		return testenv.PerCall(t, 10, func() {
			if _, err := Parse(strings.NewReader(file)); err == nil {
				t.Error("an array with an element of many")
			}
		}).Octets
	}
	if a, b := measure(small), measure(large); b > a+4<<10 {
		t.Errorf("%d octets, and %d for a larger dimension", a, b)
	}
}
