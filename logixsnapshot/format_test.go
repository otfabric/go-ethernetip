// SPDX-License-Identifier: MIT

package logixsnapshot

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

func golden(t testing.TB) string {
	t.Helper()
	b, err := os.ReadFile("testdata/shapes.json")
	must(t, err)
	return string(b)
}

// White space is free, and nothing else is.
func TestParseStrict(t *testing.T) {
	good := golden(t)
	for name, s := range map[string]string{"as written": good, "with other line ends": strings.ReplaceAll(good, "\n", "\r\n"), "on one line": strings.ReplaceAll(good, "\n", "")} {
		if _, err := Parse(strings.NewReader(s)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, tc := range map[string]struct{ old, new string }{
		"no format":           {`"format": "otfabric-logix-snapshot",`, ``},
		"another format":      {`otfabric-logix-snapshot`, `x`},
		"another field":       {`"changes": "none",`, `"changes": "none", "more": 1,`},
		"a field twice":       {`"changes": "none",`, `"changes": "none", "changes": "none",`},
		"another order":       {`"type": "INT",` + "\n      " + `"dims": [2, 3],`, `"dims": [2, 3], "type": "INT",`},
		"unknown changes":     {`"changes": "none"`, `"changes": "some"`},
		"a time zone":         {`59.000001Z",` + "\n  " + `"finished"`, `59.000001+00:00",` + "\n  " + `"finished"`},
		"a longer time":       {`59.000001Z",` + "\n  " + `"finished"`, `59.0000010Z",` + "\n  " + `"finished"`},
		"no time":             {`"started": "2026`, `"started": "x`},
		"a number as text":    {`"value": -5`, `"value": "-5"`},
		"a fraction":          {`"value": -5`, `"value": -5.0`},
		"an exponent":         {`"value": -5`, `"value": -5e0`},
		"beyond the type":     {`"value": -5`, `"value": -2147483649`},
		"null":                {`"value": -5`, `"value": null`},
		"a BOOL for a DINT":   {`"value": -5`, `"value": true`},
		"a list for a DINT":   {`"value": -5`, `"value": [-5]`},
		"a member for a DINT": {`"value": -5`, `"value": {"X": 1}`},
		"a LINT as a number":  {`"X": "9"`, `"X": 9`},
		"a LINT with a plus":  {`"X": "9"`, `"X": "+9"`},
		"a LINT with a zero":  {`"X": "9"`, `"X": "09"`},
		"a long REAL":         {`"Y": "-2"`, `"Y": "-2.0"`},
		"a NaN without bits":  {`"Y": "-2"`, `"Y": "NaN"`},
		"bits of no NaN":      {`"Y": "-2"`, `"Y": "NaN:00000000"`},
		"another escape":      {`"Name": "Line 1"`, `"Name": "$4Cine 1"`},
		"a JSON escape":       {`"Name": "Line 1"`, `"Name": "\u004cine 1"`},
		"a character":         {`"Name": "Line 1"`, `"Name": "Liné 1"`},
		"a member less":       {`"On": false,` + "\n          " + `"Off": true,`, `"On": false,`},
		"an element less":     {`[0, 1, 2, 10, 11, 12]`, `[0, 1, 2, 10, 11]`},
		"an element more":     {`[0, 1, 2, 10, 11, 12]`, `[0, 1, 2, 10, 11, 12, 13]`},
		"a dimension of 0":    {`"dims": [2, 3]`, `"dims": [0, 3]`},
		"no dimension":        {`"dims": [2, 3]`, `"dims": []`},
		"four dimensions":     {`"dims": [2, 3]`, `"dims": [2, 3, 1, 1]`},
		"a negative one":      {`"dims": [2, 3]`, `"dims": [-2, 3]`},
		"many elements":       {`"dims": [2, 3]`, `"dims": [2147483647, 2147483647, 2147483647]`},
		"an unknown type":     {`"type": "INT",`, `"type": "WORD",`},
		"an unknown access":   {`"access": "read-only"`, `"access": "write-only"`},
		"an unknown reason":   {`"$unreadable": "not-listed"`, `"$unreadable": "gone"`},
		"a status too many":   {`"$unreadable": "not-listed"`, `"$unreadable": "not-listed", "status": "0x01"`},
		"no status":           {`"$unreadable": "not-listed"`, `"$unreadable": "refused"`},
		"a status of 0":       {`"$unreadable": "not-listed"`, `"$unreadable": "refused", "status": "0x00"`},
		"a short status":      {`"$unreadable": "not-listed"`, `"$unreadable": "refused", "status": "0xF"`},
		"an extended of 0":    {`"$unreadable": "not-listed"`, `"$unreadable": "refused", "status": "0x0F", "extended": "0x0000"`},
		"a type less":         {`{"name": "X", "type": "LINT"}`, `{"name": "X", "type": "Gone"}`},
		"a type in itself":    {`{"name": "X", "type": "LINT"}`, `{"name": "X", "type": "Shape"}`},
		"elements of 0":       {`"type": "INT", "elements": 2`, `"type": "INT", "elements": 0`},
		"a type named DINT":   {`"name": "Named"`, `"name": "dint"`},
		"types not in order":  {`"name": "Named"`, `"name": "Zed"`},
		"tags not in order":   {`"name": "Bits"`, `"name": "Zed"`},
		"a member twice":      {`{"name": "On", "type": "BOOL"}`, `{"name": "x", "type": "BOOL"}`},
		"a bad member":        {`{"name": "On", "type": "BOOL"}`, `{"name": "$On", "type": "BOOL"}`},
		"a big vendor":        {`"vendor": 65535`, `"vendor": 65536`},
		"a bad serial":        {`"serial": "0x`, `"serial": "`},
		"a bad product name":  {`"name": "OT Fabric`, `"name": "$OT Fabric`},
	} {
		s := strings.Replace(good, tc.old, tc.new, 1)
		if s == good {
			t.Errorf("%s: nothing replaced", name)
			continue
		}
		if got, err := Parse(strings.NewReader(s)); !errors.Is(err, ErrFormat) || got != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, s := range map[string]string{"nothing": "", "a list": "[]", "half": good[:len(good)/2], "twice": good + good, "no tag": good[:strings.Index(good, `"tags": [`)] + `"tags": []}`} {
		if _, err := Parse(strings.NewReader(s)); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := Parse(strings.NewReader(strings.Replace(good, `"version": 1`, `"version": 2`, 1))); !errors.Is(err, ErrVersion) {
		t.Errorf("version 2: %v", err)
	}
	if _, err := Parse(iotest.ErrReader(os.ErrClosed)); !errors.Is(err, os.ErrClosed) {
		t.Errorf("a reader that fails: %v", err)
	}
}

func minimal(types, tags string) string {
	return `{"format": "` + Format + `", "version": 1, "started": "2026-12-31T00:00:00.000000Z", "finished": "2026-12-31T00:00:00.000000Z", "changes": "none", "types": [` + types + `], "tags": [` + tags + `]}`
}

func minimalTag(name, typ, value string) string {
	return `{"name": "` + name + `", ` + typ + `"access": "read-write", "from": "2026-12-31T00:00:00.000000Z", "to": "2026-12-31T00:00:00.000000Z", "value": ` + value + `}`
}

// repeat joins n texts.
func repeat(n int, f func(i int) string) string {
	var b strings.Builder
	for i := range n {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(f(i))
	}
	return b.String()
}

func TestParseLimits(t *testing.T) {
	t.Parallel()
	member := func(i int) string { return fmt.Sprintf(`{"name": "M%06d", "type": "DINT"}`, i) }
	dint := func(i int) string { return minimalTag(fmt.Sprintf("T%06d", i), `"type": "DINT", `, "0") }
	// n types: the last one has a member of each other one.
	types := func(n int) string {
		return repeat(n-1, func(i int) string { return fmt.Sprintf(`{"name": "Y%06d", "members": []}`, i) }) +
			`,{"name": "Z", "members": [` + repeat(n-1, func(i int) string { return fmt.Sprintf(`{"name": "M%06d", "type": "Y%06d"}`, i, i) }) + `]}`
	}
	made := func(typ string) string { return minimalTag("T", `"type": "`+typ+`", `, `{"$unreadable": "size"}`) }
	list := func(n int) string {
		return minimalTag("T", fmt.Sprintf(`"type": "DINT", "dims": [%d], `, n), "["+repeat(n, func(int) string { return "0" })+"]")
	}
	for name, tc := range map[string]struct {
		s    string
		fits bool
	}{
		"tags":         {minimal("", repeat(MaxTags, dint)), true},
		"tags more":    {minimal("", repeat(MaxTags+1, dint)), false},
		"types":        {minimal(types(MaxTypes), made("Z")), true},
		"types more":   {minimal(types(MaxTypes+1), made("Z")), false},
		"members":      {minimal(`{"name": "Y", "members": [`+repeat(MaxMembers, member)+`]}`, made("Y")), true},
		"members more": {minimal(`{"name": "Y", "members": [`+repeat(MaxMembers+1, member)+`]}`, made("Y")), false},
		"values":       {minimal("", list(MaxValues-1)), true},
		"values more":  {minimal("", list(MaxValues)), false},
		"file":         {minimal("", dint(0)) + strings.Repeat(" ", MaxFile), false},
	} {
		s, err := Parse(strings.NewReader(tc.s))
		if tc.fits && err != nil || !tc.fits && (!errors.Is(err, ErrLimit) || s != nil) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// chain is n structures, each in the next.
func chain(n int) string {
	return repeat(n, func(i int) string {
		if i == 0 {
			return `{"name": "Y000", "members": [{"name": "M", "type": "DINT"}]}`
		}
		return fmt.Sprintf(`{"name": "Y%03d", "members": [{"name": "M", "type": "Y%03d"}, {"name": "N", "type": "Y%03d"}]}`, i, i-1, i-1)
	})
}

func TestParseNesting(t *testing.T) {
	x := func(n int) string {
		return minimalTag("T", fmt.Sprintf(`"type": "Y%03d", `, n-1), `{"$unreadable": "size"}`)
	}
	if _, err := Parse(strings.NewReader(minimal(chain(maxNesting), x(maxNesting)))); err != nil {
		t.Error(err)
	}
	if _, err := Parse(strings.NewReader(minimal(chain(maxNesting+1), x(maxNesting+1)))); !errors.Is(err, ErrFormat) || !strings.Contains(err.Error(), "nested") {
		t.Error(err)
	}
	// Types that double at each level are compared once each.
	s, err := Parse(strings.NewReader(minimal(chain(maxNesting), minimalTag("T", `"type": "Y031", `, `{"$unreadable": "size"}`))))
	must(t, err)
	if r := compared(t, s, s); r.Schema != SchemaCompatible {
		t.Errorf("%+v", r)
	}
}

func TestWriteFails(t *testing.T) {
	t.Parallel()
	s, err := Parse(strings.NewReader(golden(t)))
	must(t, err)
	r, w := io.Pipe()
	must(t, r.Close())
	if err := s.Write(w); !errors.Is(err, io.ErrClosedPipe) {
		t.Error(err)
	}
	for name, change := range map[string]func(*Snapshot){
		"year":              func(s *Snapshot) { s.Started = time.Date(12026, 1, 1, 0, 0, 0, 0, time.UTC) },
		"tags":              func(s *Snapshot) { s.Tags = nil },
		"project outcome":   func(s *Snapshot) { s.Tags[0].Project = &TagProject{Outcome: "fine"} },
		"codes":             func(s *Snapshot) { s.Tags[0].Project = &TagProject{Outcome: "compatible", Codes: []string{"b", "a"}} },
		"fingerprint":       func(s *Snapshot) { s.Project = &Project{Fingerprint: "é"} },
		"value and reason":  func(s *Snapshot) { s.Tags[0].Value.Unreadable = &Unreadable{Code: CodeSize} },
		"a value untyped":   func(s *Snapshot) { s.Tags[1].Value = Value{Text: "1"} },
		"access":            func(s *Snapshot) { s.Tags[0].Access = 9 },
		"a type that is no": func(s *Snapshot) { s.Tags[0].Type = "Gone" },
	} {
		s, err := Parse(strings.NewReader(golden(t)))
		must(t, err)
		change(s)
		var b bytes.Buffer
		if err := s.Write(&b); !errors.Is(err, ErrFormat) || b.Len() != 0 {
			t.Errorf("%s: %v, %d octets", name, err, b.Len())
		}
	}
	large := &Snapshot{Tags: []Tag{{Name: "T", Type: "STRING", Dims: []int{140000}}}}
	for range 140000 {
		large.Tags[0].Value.Parts = append(large.Tags[0].Value.Parts, Value{Text: strings.Repeat("$01", 82)})
	}
	if err := large.Write(io.Discard); !errors.Is(err, ErrLimit) {
		t.Errorf("a file above the limit: %v", err)
	}
}

// What Parse accepts is written again as it was, and equals itself.
func FuzzParse(f *testing.F) {
	f.Add([]byte(golden(f)))
	f.Add([]byte(minimal("", minimalTag("T", `"type": "STRING", `, `"a$$$0D$[41]"`))))
	f.Add([]byte(minimal("", minimalTag("T", `"type": "LREAL", `, `"NaN:7FF0000000000001"`))))
	f.Add([]byte(minimal(chain(3), minimalTag("T", `"type": "Y001", "dims": [2], `, `[{"M": {"M": 1}, "N": {"M": 2}}, {"$unreadable": "refused", "status": "0xFF", "extended": "0x2105"}]`))))
	f.Add([]byte(strings.Replace(minimal("", minimalTag("T", ``, `{"$unreadable": "not-listed"}`)), "read-write", "unknown", 1)))
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := Parse(bytes.NewReader(b))
		if err != nil {
			if !errors.Is(err, ErrFormat) && !errors.Is(err, ErrLimit) && !errors.Is(err, ErrVersion) {
				t.Fatal(err)
			}
			return
		}
		out := file(t, s)
		if again, err := Parse(bytes.NewReader(out)); err != nil || compared(t, s, again).Values == ValuesChanged {
			t.Fatal(err)
		}
	})
}

// Any octets of a STRING, a REAL and an LREAL come back from their text.
func FuzzText(f *testing.F) {
	f.Add([]byte("\x05\x00\x00\x00a$\r[]"))
	f.Add([]byte{0, 0, 0xC0, 0x7F, 0, 0, 0xF8, 0xFF})
	f.Fuzz(func(t *testing.T, b []byte) {
		all := append(append([]byte(nil), b...), make([]byte, 88)...)[:86]
		text := stringText(append(all, 0, 0))
		if back, ok := stringOctets(text); !ok || !bytes.Equal(back[:86], all) || !validText(typeString, text) {
			t.Fatalf("%x gives %q gives %x", all, text, back)
		}
		for typ, a := range atoms {
			if typ == "BOOL" {
				continue
			}
			text, err := atomText(a, all[:a.Size()])
			if err != nil || !validText(typ, text) {
				t.Fatalf("%s %x: %q, %v", typ, all[:a.Size()], text, err)
			}
			n := node{name: typ, atom: a}
			if n.decode(all[:a.Size()]).Text != text {
				t.Fatalf("%s: two texts", typ)
			}
		}
	})
}
