// SPDX-License-Identifier: MIT

package l5x

import (
	"bytes"
	"strconv"
	"strings"
	"testing"

	"github.com/otfabric/go-ethernetip/internal/testenv"
)

// hostile returns files of about n octets, each made of what costs a reader
// the most of one kind.
func hostile(n int) map[string]string {
	fill := func(head, tail string, unit func(i int) string) string {
		var b strings.Builder
		b.WriteString(fileStart + head)
		for i := 0; b.Len() < n; i++ {
			b.WriteString(unit(i))
		}
		return b.String() + tail + fileEnd
	}
	id := func(i int) string { return strconv.FormatInt(int64(i), 36) }
	return map[string]string{
		"elements": fill(`<Tags><Tag Name="A" TagType="Base" DataType="SINT" Dimensions="2147483647"><Data Format="Decorated"><Array DataType="SINT" Dimensions="2147483647">`,
			`</Array></Data></Tag></Tags>`, func(i int) string { return `<Element Index="[` + strconv.Itoa(i) + `]" Value="1"/>` }),
		"members of a value": fill(`<Tags><Tag Name="A" TagType="Base" DataType="T"><Data Format="Decorated"><Structure>`,
			`</Structure></Data></Tag></Tags>`, func(i int) string { return `<DataValueMember Name="` + id(i) + `"/>` }),
		"tags":       fill("<Tags>", "</Tags>", func(i int) string { return `<Tag Name="` + id(i) + `" TagType="Base" DataType="T` + id(i) + `"/>` }),
		"aliases":    fill(`<Tags><Tag Name="_" TagType="Base" DataType="DINT"/>`, "</Tags>", func(i int) string { return `<Tag Name="` + id(i) + `" TagType="Alias" AliasFor="_.1"/>` }),
		"no targets": fill("<Tags>", "</Tags>", func(i int) string { return `<Tag Name="` + id(i) + `" TagType="Alias" AliasFor="_"/>` }),
		"excluded":   fill("<Tags>", "</Tags>", func(i int) string { return `<Tag Name="` + id(i) + `"/>` }),
		"types":      fill("<DataTypes>", "</DataTypes>", func(i int) string { return `<DataType Name="T` + id(i) + `"/>` }),
		"members":    fill(`<DataTypes><DataType Name="T"><Members>`, "</Members></DataType></DataTypes>", func(i int) string { return `<Member Name="` + id(i) + `" DataType="X"/>` }),
		"programs":   fill("<Programs>", "</Programs>", func(i int) string { return `<Program Name="P` + id(i) + `"/>` }),
		"skipped":    fill("", "", func(int) string { return "<a/>" }),
		"attributes": fill("", "", func(int) string { return `<a b="" c="" d="" e="" f="" g="" h="" i=""/>` }),
		"text":       fill("<Description>", "</Description>", func(int) string { return "&lt;" }),
		"comments":   fill("", "", func(int) string { return "<!---->" }),
	}
}

// The memory a file takes grows with its size and not faster, whatever it is
// made of: per octet, no more than budgetPerOctet. What costs most is an
// element of a few octets that becomes a record: the XML decoder allocates
// its name and attributes, and the slice of records grows by copying.
func TestParseAllocationBudget(t *testing.T) {
	const budgetPerOctet = 96
	many := WithLimits(Limits{Types: 1 << 20, Components: 1 << 20})
	for _, size := range []int{64 << 10, 512 << 10} {
		for name, file := range hostile(size) {
			var err error
			got := testenv.PerCall(t, 2, func() { _, err = Parse(strings.NewReader(file), many) })
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			t.Logf("%7d octets of %-20s %5.1f per octet", len(file), name, float64(got.Octets)/float64(len(file)))
			if got.Octets > budgetPerOctet*uint64(len(file))+64<<10 {
				t.Errorf("%s: %d octets allocated for a file of %d", name, got.Octets, len(file))
			}
		}
	}
}

// Nothing is allocated for what a file only declares.
func TestDeclaredSizesAllocateNothing(t *testing.T) {
	file := func(n string) string {
		return fileStart + types(dataType("T", memberOf("M", "DINT", `Dimension="`+n+`"`))) +
			tags(baseTag("A", "DINT", `Dimensions="`+n+`"`, decorated(array("DINT", n, element("0", "1"))))) + fileEnd
	}
	measure := func(n string) uint64 {
		return testenv.PerCall(t, 10, func() {
			if _, err := Parse(strings.NewReader(file(n))); err != nil {
				t.Fatal(err)
			}
		}).Octets
	}
	small, large := measure("1000000001"), measure("2147483647")
	if one := measure("0000000001"); small > one+testenv.ErrorOctets || large > one+testenv.ErrorOctets {
		t.Errorf("%d octets for one element, %d and %d for many", one, small, large)
	}
}

func BenchmarkParse(b *testing.B) {
	file := []byte(hostile(1 << 20)["elements"])
	b.SetBytes(int64(len(file)))
	for b.Loop() {
		if _, err := Parse(bytes.NewReader(file)); err != nil {
			b.Fatal(err)
		}
	}
}
