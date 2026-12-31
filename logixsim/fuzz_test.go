// SPDX-License-Identifier: MIT

package logixsim

import (
	"bytes"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/otfabric/go-ethernetip/l5x"
)

// Whatever a project declares, it can be simulated: each tag is served or has a
// finding, every member lies inside its structure and overlaps no other, and
// the same file gives the same controller.
func FuzzNew(f *testing.F) {
	b, err := os.ReadFile(demoFile)
	must(f, err)
	f.Add(string(b))
	const open = `Constant="false" ` + rw
	for _, s := range []string{
		`<DataTypes>` + typeOf("T", "ZZZZZZZZZZT0 SINT hidden", "A BIT ZZZZZZZZZZT0 7", "B BOOL[32]", "C TIMER", "D STRING", "E INT", "F SINT", "G SINT", "H INT") + `</DataTypes><Tags>` +
			tag("X", "T", open+` Dimensions="2 2"`, "") + alias("Y", "X[1,1].C.PRE.3") + alias("Q", "X[0,1].B[31]") + `</Tags>`,
		`<Tags>` + tag("B", "BOOL", open+` Dimensions="32"`, decorated(`<Array DataType="BOOL" Dimensions="32"><Element Index="[3]" Value="1"/></Array>`)) + alias("C", "B[3]") + `</Tags>`,
		`<Programs><Program Name="P"><Tags>` + tag("S", "STRING", open, `<Data Format="String" Length="2">'ab'</Data>`) + `</Tags></Program></Programs>`,
	} {
		f.Add(fileStart + s + fileEnd)
	}
	symbols := regexp.MustCompile(`^(?i:program:[a-z_][a-z0-9_]{0,39}\.)?[A-Za-z_][A-Za-z0-9_]{0,39}$`)
	limits := l5x.WithLimits(l5x.Limits{FileSize: 1 << 18})
	f.Fuzz(func(t *testing.T, s string) {
		p, err := l5x.Parse(strings.NewReader(s), limits)
		if err != nil {
			return
		}
		c, err := New(p)
		if err != nil {
			t.Fatal(err)
		}
		r := c.Report()
		tags := len(p.Tags)
		for _, g := range p.Programs {
			tags += len(g.Tags)
		}
		left := 0
		for _, x := range r.Findings {
			if x.LeftOut && x.Kind == FoundTag && x.Code != CodeExcluded {
				left++
			}
			if x.Code == CodeName && symbols.MatchString(x.Name) {
				t.Fatalf("the emulation refuses a tag of a project: %+v", x)
			}
			if x.Code == CodeValue && strings.HasPrefix(x.Msg, "the start value is given") {
				t.Fatalf("a value that was read does not fit: %+v", x)
			}
		}
		if len(r.Served)+left != tags {
			t.Fatalf("%d tags, %d served, %d left out", tags, len(r.Served), left)
		}
		sizes := map[uint16]uint32{0xFCE: 88}
		for _, l := range r.Layouts {
			sizes[l.Template.ID] = l.Template.Size
			end := uint32(0)
			for _, m := range l.Template.Members {
				if d, ok := p.Type(l.Type); ok {
					if x, ok := d.Member(m.Name); !ok || x.Hidden != m.Hidden() {
						t.Fatalf("%s.%s: hidden in one only", l.Type, m.Name)
					}
				}
				size := uint32(m.Type.Atomic().Size())
				if m.Type.IsStruct() {
					size = sizes[m.Type.Template()]
				} else if size == 1 && m.Info < 8 && m.Offset < end {
					continue // a bit of a host
				}
				if m.Type.Dims() > 0 {
					size *= uint32(m.Info)
				}
				if size == 0 || m.Offset < end || m.Offset+size > l.Template.Size {
					t.Fatalf("%s.%s: %+v after %d in %d", l.Type, m.Name, m, end, l.Template.Size)
				}
				end = m.Offset + size
			}
		}
		again, err := New(p)
		if err != nil || !reflect.DeepEqual(again.Report(), r) {
			t.Fatalf("another report, %v", err)
		}
		for _, name := range r.Served {
			x, err1 := c.Tags().Get(name)
			y, err2 := again.Tags().Get(name)
			if err1 != nil || err2 != nil || x.Type != y.Type || !bytes.Equal(x.Data, y.Data) {
				t.Fatalf("%s: %v %v, %v %v", name, x, y, err1, err2)
			}
		}
	})
}
