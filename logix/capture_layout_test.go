// SPDX-License-Identifier: MIT

package logix_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/internal/testenv"
	"github.com/otfabric/go-ethernetip/l5x"
	"github.com/otfabric/go-ethernetip/logix"
	"github.com/otfabric/go-ethernetip/logixsim"
)

// layoutOf returns the simulated layouts of the types and tags in an L5X text,
// by name in upper case.
func layoutOf(t *testing.T, types, tags string) map[string]logix.Template {
	t.Helper()
	p, err := l5x.Parse(strings.NewReader(`<RSLogix5000Content SchemaRevision="1.0" SoftwareRevision="35.00" TargetType="Controller" ContainsContext="false"><Controller Use="Target" Name="C"><DataTypes>` +
		types + `</DataTypes><Tags>` + tags + `</Tags></Controller></RSLogix5000Content>`))
	if err != nil {
		t.Fatal(err)
	}
	ls, fs := logixsim.Layouts(p)
	if len(fs) != 0 {
		t.Errorf("findings %+v", fs)
	}
	out := map[string]logix.Template{}
	for _, l := range ls {
		out[strings.ToUpper(l.Type)] = l.Template
	}
	return out
}

// The templates that RSLogix 5000 writes to a 1756-L61, declared in an L5X
// file, get the recorded offsets and sizes back from the rules of the simulated
// layout.
func TestCaptureLayoutRules(t *testing.T) {
	compared := 0
	for _, c := range downloads(t, messages(recording(t, "malcolm-enip"))) {
		var xml strings.Builder
		name := func(id uint16) string { return fmt.Sprintf("T%d", id) }
		recorded := map[uint16]*logix.Template{}
		cl := testenv.Must(logix.New(c))
		for id := range c.templates {
			tm, err := cl.Template(context.Background(), uint16(id))
			if err != nil {
				t.Fatal(err)
			}
			recorded[uint16(id)] = tm
			fmt.Fprintf(&xml, `<DataType Name="%s" Family="NoFamily" Class="User"><Members>`, name(uint16(id)))
			for _, m := range tm.Members {
				typ, n := m.Type.Atomic().String(), int(m.Info)
				if m.Type.IsStruct() {
					typ = name(m.Type.Template())
				} else if m.Type.Atomic() == cip.TypeDWORD {
					typ, n = "BOOL", 32*n
				}
				fmt.Fprintf(&xml, `<Member Name="%s" DataType="%s" Dimension="%d" Hidden="false" ExternalAccess="Read/Write"/>`, m.Name, typ, n)
			}
			xml.WriteString(`</Members></DataType>`)
		}
		got := layoutOf(t, xml.String(), "")
		for id, want := range recorded {
			g := got[name(id)]
			if g.Size != want.Size || len(g.Members) != len(want.Members) {
				t.Errorf("%s: %d octets, %d members, recorded %d and %d", want.Name, g.Size, len(g.Members), want.Size, len(want.Members))
				continue
			}
			for i, m := range want.Members {
				if x := g.Members[i]; x.Name != m.Name || x.Offset != m.Offset || x.Info != m.Info || x.Type.Atomic() != m.Type.Atomic() && !m.Type.IsStruct() {
					t.Errorf("%s: %+v, recorded %+v", want.Name, x, m)
				}
			}
			compared++
		}
	}
	if compared != 10 {
		t.Errorf("%d templates compared", compared)
	}
}

// checkPredefined compares a recorded template of a predefined type with the
// one of the simulated controller.
func checkPredefined(t *testing.T, tm *logix.Template) {
	t.Helper()
	got := layoutOf(t, "", `<Tag Name="X" TagType="Base" DataType="`+tm.Name+`" Constant="false" ExternalAccess="Read/Write"/>`)[tm.Name]
	if got.Name != tm.Name || got.Handle != tm.Handle || got.Size != tm.Size || !slices.Equal(got.Members, tm.Members) {
		t.Errorf("simulated %+v, recorded %+v", got, tm)
	}
}
