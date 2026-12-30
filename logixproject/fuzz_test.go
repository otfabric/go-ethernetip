// SPDX-License-Identifier: MIT

package logixproject

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/otfabric/go-ethernetip/l5x"
)

// Whatever a project declares, it does not differ from itself, what it leaves
// open is not compatible, and its text can be written for all and for each
// tag. The Go code of it is Go.
func FuzzCompare(f *testing.F) {
	f.Add(readDemo(f))
	for _, s := range []string{
		"", `<Tags>` + tagOf("A", "TIMER", "") + aliasOf("B", "A.PRE", "Read Only") + aliasOf("C", "B", "Read/Write") + `</Tags>`,
		`<DataTypes>` + typeOf("O", memberOf("I", "I", "")) + typeOf("I", memberOf("X", "DINT", `Dimension="2"`)) + `</DataTypes><Tags>` + tagOf("T", "O", `Dimensions="2 2"`) + aliasOf("P", "T[1,1].I.X[0].3", "None") + `</Tags>`,
		`<Tags>` + tagOf("S", "DINT", `Class="Safety"`) + `</Tags><Programs><Program Name="M"><Tags>` + tagOf("S", "DINT", `Usage="InOut"`) + aliasOf("Q", "S", "Read/Write") + `</Tags></Program></Programs>`,
	} {
		f.Add(fileStart + s + fileEnd)
	}
	limits := l5x.WithLimits(l5x.Limits{FileSize: 1 << 18})
	f.Fuzz(func(t *testing.T, s string) {
		p, err := l5x.Parse(strings.NewReader(s), limits)
		if err != nil {
			return
		}
		r := Compare(p, p)
		if r.Outcome == Incompatible || len(r.Additional) != 0 {
			t.Fatalf("not the same as itself: %v, additional %v", reasons(r), r.Additional)
		}
		if r.Outcome == Compatible && slices.ContainsFunc(r.Declarations, func(d *Declaration) bool { return d.Outcome == Indeterminate }) {
			t.Fatal("compatible with something that is open")
		}
		again, err := l5x.Parse(strings.NewReader(s), limits)
		if err != nil || Fingerprint(again) != Fingerprint(p) {
			t.Fatalf("two fingerprints of one file, %v", err)
		}
		src, err := GenerateGo(p, GenerateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if other, err := GenerateGo(again, GenerateOptions{}); err != nil || !bytes.Equal(src, other) {
			t.Fatalf("other code for the same file, %v", err)
		}
		check := func(program string, tags []l5x.Tag) {
			for i := range tags {
				name := fullName(program, tags[i].Name)
				if _, err := FingerprintSelection(p, []string{name}); err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				// Nothing but the declared name comes back, and what gets a
				// write is what the file says may be written.
				code, err := GenerateGo(p, GenerateOptions{Tags: []string{strings.ToUpper(name)}})
				if one, err1 := GenerateGo(p, GenerateOptions{Tags: []string{name, name}}); err != nil || err1 != nil || !bytes.Equal(code, one) {
					t.Fatalf("%s: other code in upper case, %v, %v", name, err, err1)
				}
				ref, err := p.Lookup(program, tags[i].Name)
				if bytes.Contains(code, []byte("logix.Bind[")) && (err != nil || !ref.Writable() || tags[i].Kind == l5x.TagAlias) {
					t.Fatalf("%s gets a write", name)
				}
				if d, ok := r.Declaration(DeclaredTag, name); !ok || d.Outcome == Compatible && (err != nil || ref.Access == l5x.AccessUnknown) {
					t.Fatalf("%s: %+v, %v", name, d, err)
				}
			}
		}
		check("", p.Tags)
		for i := range p.Programs {
			check(p.Programs[i].Name, p.Programs[i].Tags)
		}
	})
}
