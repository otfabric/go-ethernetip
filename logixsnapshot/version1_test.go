// SPDX-License-Identifier: MIT

package logixsnapshot

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/otfabric/go-ethernetip/logix"
)

// version1 are files of version 1, written by hand from docs/SNAPSHOT.md and
// not by this package. They are never changed, and none is taken away: every
// release reads them, and as long as it writes version 1 writes the same text.
// What makes this test fail is another version, and not another checksum here.
var version1 = map[string]string{
	"limits.json":     "cf4de9837ef9ce7acc19f89f9f618a8abff0b437a00708179e5ab25d17ca1154",
	"names.json":      "c458da8deaf6ca63cbe105b729e20a8811969b08e139437d760d1969bfee298a",
	"structures.json": "85fa77fbf181e82a4271a582fd86cc06a017afabcc893f690abac7cbba666528",
	"unreadable.json": "37ecc9601eba80cb85670b0e422bbc4eb2e9808fae0687c197a7f25d07e9f0ba",
	"values.json":     "4c9a7ef01ef0ff87fd49d7acd0722f94bccf9fe5b1fdadb8dd1469b2d03ccf76",
}

func TestVersion1IsReadForever(t *testing.T) {
	files, err := filepath.Glob("testdata/v1/*")
	must(t, err)
	if len(files) != len(version1) {
		t.Errorf("%d files, want %d", len(files), len(version1))
	}
	read := map[string]*Snapshot{}
	for name, sum := range version1 {
		b, err := os.ReadFile(filepath.Join("testdata/v1", name))
		must(t, err)
		if got := sha256.Sum256(b); hex.EncodeToString(got[:]) != sum {
			t.Errorf("%s was changed: %x", name, got)
		}
		s, err := Parse(bytes.NewReader(b))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var out bytes.Buffer
		must(t, s.Write(&out))
		if !bytes.Equal(out.Bytes(), b) {
			t.Errorf("%s is written in another way:\n%s", name, out.Bytes())
		}
		read[name] = s
	}
	value := func(file, tag string, path ...int) Value {
		x, ok := read[file].Tag(tag)
		if !ok {
			t.Fatalf("%s: no %s", file, tag)
		}
		v := x.Value
		for _, i := range path {
			v = v.Parts[i]
		}
		return v
	}
	for _, tc := range []struct {
		file, tag string
		path      []int
		want      string
	}{
		{"values.json", "bits", []int{31}, "true"},
		{"values.json", "Cube", []int{5}, "127"}, // [1,0,2]
		{"values.json", "Lint", []int{1}, "9007199254740993"},
		{"values.json", "Ulint", nil, "18446744073709551615"},
		{"values.json", "Lreal", []int{8}, "NaN:FFF0000000000001"},
		{"values.json", "Real", []int{1}, "-0"},
		{"values.json", "Text", []int{2}, `5$$ "quoted" \`},
		{"structures.json", "Pumps", []int{0, 2}, "9223372036854775807"},
		{"structures.json", "Pumps", []int{0, 3, 1, 0}, "NaN:7FC00001"},
	} {
		if got := value(tc.file, tc.tag, tc.path...).Text; got != tc.want {
			t.Errorf("%s %v is %q, want %q", tc.tag, tc.path, got, tc.want)
		}
	}
	if u := value("structures.json", "Pumps", 1, 2).Unreadable; u == nil || *u != (Unreadable{CodeRefused, 0xFF, 0x2105}) {
		t.Errorf("%+v", u)
	}
	// Two texts that one octet makes different: the characters, and what is
	// behind the length.
	b, ok := stringOctets(value("values.json", "Text", 4).Text)
	if !ok || !bytes.Equal(b[:10], []byte("\x02\x00\x00\x00abcde\x00")) {
		t.Errorf("%x", b)
	}
	s := read["values.json"]
	if c := s.Controller; !s.ChangesTold || s.Project != nil || c == nil || *c != (Controller{1, 14, 166, 36, 11, 0xC0FFEE, `1756-L83E/B $$ $E9 "\`}) {
		t.Errorf("%+v %+v", s, c)
	}
	if want := time.Date(2026, 12, 31, 23, 59, 59, 999998000, time.UTC); !s.Started.Equal(want) || s.Finished.Sub(s.Started) != 5*time.Microsecond {
		t.Errorf("%v to %v", s.Started, s.Finished)
	}
	u := read["unreadable.json"]
	if u.ChangesTold || u.Controller != nil || u.Tags[1].Access != logix.AccessNone || u.Tags[2].State() != StateNotListed || u.Tags[0].State() != StateUnreadable || read["structures.json"].Tags[0].State() != StatePartial {
		t.Errorf("%+v", u)
	}
	// Each access and each outcome of a project, by its meaning and not only as
	// the same text again.
	n := read["names.json"]
	got := map[string]string{}
	for i := range n.Tags {
		g := &n.Tags[i]
		got[g.Name] = fmt.Sprint(g.Type, ", ", g.Access == logix.AccessReadWrite, g.Access == logix.AccessReadOnly, g.Access == logix.AccessNone, g.Access == logix.AccessUnknown, ", ", g.Project.Outcome, g.Project.Codes)
	}
	want := map[string]string{
		"Alias":          "INT, true false false false, indeterminate[alias-target constant]",
		"Changed":        "DINT, false true false false, incompatible[type]",
		"Fits":           "DINT, true false false false, compatible[]",
		"Local:1:I":      "AB:1756_DI:I:0, false true false false, excluded[module]",
		"Local:1:I.Data": "DINT, false true false false, not-declared[]",
		"New":            "BOOL, false false false true, not-declared[]",
		"Odd":            "A type of 2 words, false false true false, not-declared[]",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%q", got)
	}
	l := read["limits.json"]
	deep := l.Tags[1].Value
	for range maxNesting {
		deep = deep.Parts[0]
	}
	if len(l.Tags[0].Project.Codes) != maxCodes || len(l.Tags[0].Value.Parts) != 4096 || deep.Text != "5" || len(l.Tags[2].Name) != maxName {
		t.Errorf("%d codes, %d values, %+v", len(l.Tags[0].Project.Codes), len(l.Tags[0].Value.Parts), deep)
	}
	// Each compared with itself: equal when everything is known.
	for name, want := range map[string]struct {
		o Outcome
		s Schema
		v Values
	}{
		"values.json":     {OutcomeEqual, SchemaCompatible, ValuesEqual},
		"structures.json": {OutcomeIndeterminate, SchemaCompatible, ValuesIndeterminate},
		"limits.json":     {OutcomeEqual, SchemaCompatible, ValuesEqual},
		"names.json":      {OutcomeIndeterminate, SchemaIndeterminate, ValuesEqual},
		"unreadable.json": {OutcomeIndeterminate, SchemaIndeterminate, ValuesIndeterminate},
	} {
		if r := compared(t, read[name], read[name]); r.Outcome != want.o || r.Schema != want.s || r.Values != want.v {
			t.Errorf("%s with itself: %s, %s, %s", name, r.Outcome, r.Schema, r.Values)
		}
	}
}
