// SPDX-License-Identifier: MIT

package logixsnapshot

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/otfabric/go-ethernetip/logix"
)

// contract checks what Write promises: a snapshot that it writes is read again
// as the same one, and of one that it refuses nothing is written.
func contract(t testing.TB, s *Snapshot) error {
	t.Helper()
	var b bytes.Buffer
	if err := s.Write(&b); err != nil {
		if b.Len() != 0 || !errors.Is(err, ErrFormat) && !errors.Is(err, ErrLimit) {
			t.Fatalf("%v, and %d octets are written", err, b.Len())
		}
		return err
	}
	again, err := Parse(bytes.NewReader(b.Bytes()))
	if err != nil {
		t.Fatalf("written, and not read: %v\n%.2000s", err, b.Bytes())
	}
	if d := difference("", reflect.ValueOf(*s), reflect.ValueOf(*again)); d != "" {
		t.Fatalf("written, and read as another: %s", d)
	}
	return nil
}

// difference finds where two values part. A list that is nil has no element,
// and a time is what a file can say of it; all else counts.
func difference(at string, a, b reflect.Value) string {
	if a.Type() == reflect.TypeFor[time.Time]() {
		x, y := a.Interface().(time.Time), b.Interface().(time.Time)
		if !x.Truncate(time.Microsecond).Equal(y) {
			return fmt.Sprintf("%s: %v, %v", at, x, y)
		}
		return ""
	}
	switch a.Kind() {
	case reflect.Struct:
		for i := range a.NumField() {
			if d := difference(at+"."+a.Type().Field(i).Name, a.Field(i), b.Field(i)); d != "" {
				return d
			}
		}
	case reflect.Slice:
		if a.Len() != b.Len() {
			return fmt.Sprintf("%s: %d elements, %d", at, a.Len(), b.Len())
		}
		for i := range a.Len() {
			if d := difference(at+"["+strconv.Itoa(i)+"]", a.Index(i), b.Index(i)); d != "" {
				return d
			}
		}
	case reflect.Pointer:
		if a.IsNil() != b.IsNil() {
			return at + ": only one"
		}
		if !a.IsNil() {
			return difference(at, a.Elem(), b.Elem())
		}
	default:
		if !a.Equal(b) {
			return fmt.Sprintf("%s: %v, %v", at, a, b)
		}
	}
	return ""
}

func parsed(t testing.TB, text string) *Snapshot {
	t.Helper()
	s, err := Parse(strings.NewReader(text))
	must(t, err)
	return s
}

// Each limit from both sides: the last that fits is written and read, and the
// next is refused by both.
func TestWriterAndParserAgree(t *testing.T) {
	codes := func(n int) []string {
		var out []string
		for i := range n {
			out = append(out, fmt.Sprintf("c%06d", i))
		}
		return out
	}
	noted := func(codes []string) func(*Snapshot) {
		return func(s *Snapshot) {
			s.Project = &Project{Fingerprint: "l5x1:0"}
			for i := range s.Tags {
				s.Tags[i].Project = &TagProject{Outcome: "compatible"}
			}
			s.Tags[0].Project.Codes = codes
		}
	}
	unread := func(change func(*Snapshot)) func(*Snapshot) {
		return func(s *Snapshot) {
			s.Tags = []Tag{{Name: "T", Type: "DINT", Value: Value{Unreadable: &Unreadable{Code: CodeSize}}, From: s.Started, To: s.Started}}
			s.Types = nil
			change(s)
		}
	}
	dims := func(n ...int) func(*Snapshot) { return unread(func(s *Snapshot) { s.Tags[0].Dims = n }) }
	elements := func(n int) func(*Snapshot) {
		return unread(func(s *Snapshot) {
			s.Tags[0].Type, s.Types = "Y", []Type{{Name: "Y", Members: []Member{{"M", "DINT", n}}}}
		})
	}
	named := func(n int) func(*Snapshot) {
		return unread(func(s *Snapshot) { s.Tags[0].Name = strings.Repeat("N.", maxName)[:n] })
	}
	cases := map[string]struct {
		change func(*Snapshot)
		want   error
	}{
		"codes":                   {noted(codes(256)), nil},
		"codes more":              {noted(codes(257)), ErrLimit},
		"a code twice":            {noted([]string{"a", "a"}), ErrFormat},
		"an empty code":           {noted([]string{""}), ErrFormat},
		"a dimension":             {dims(math.MaxInt32), nil},
		"three dimensions":        {dims(math.MaxInt32, math.MaxInt32, math.MaxInt32), nil},
		"elements of a member":    {elements(math.MaxInt32), nil},
		"negative elements":       {elements(-1), ErrFormat},
		"a name":                  {named(maxName - 1), nil},
		"a name more":             {named(maxName + 1), ErrFormat}, // the next one that ends in a letter
		"no name":                 {named(0), ErrFormat},
		"tags without a project":  {func(s *Snapshot) { s.Tags[0].Project = &TagProject{Outcome: "compatible"} }, ErrFormat},
		"a project without tags":  {func(s *Snapshot) { s.Project = &Project{Fingerprint: "l5x1:0"} }, ErrFormat},
		"a type that is not used": {unread(func(s *Snapshot) { s.Types = []Type{{Name: "Y"}} }), ErrFormat},
		"a type in another case":  {unread(func(s *Snapshot) { s.Types, s.Tags[0].Type = []Type{{Name: "Yes"}}, "yes" }), ErrFormat},
		"an index in two forms":   {unread(func(s *Snapshot) { s.Tags[0].Name = "T[01]" }), ErrFormat},
		"a name with a space":     {unread(func(s *Snapshot) { s.Tags[0].Name = "T [1]" }), ErrFormat},
		"not listed with a type":  {unread(func(s *Snapshot) { s.Tags[0].Value.Unreadable.Code = CodeNotListed }), ErrFormat},
		"not listed with access": {unread(func(s *Snapshot) {
			s.Tags[0].Value.Unreadable.Code, s.Tags[0].Type, s.Tags[0].Access = CodeNotListed, "", logix.AccessReadOnly
		}), ErrFormat},
		"an array of DWORD": {unread(func(s *Snapshot) { s.Tags[0].Type, s.Tags[0].Dims = "DWORD", []int{1} }), ErrFormat},
		"a member of DWORDs": {unread(func(s *Snapshot) {
			s.Tags[0].Type, s.Types = "Y", []Type{{Name: "Y", Members: []Member{{"M", "DWORD", 1}}}}
		}), ErrFormat},
		"33 BOOLs": {unread(func(s *Snapshot) {
			s.Tags[0].Type, s.Tags[0].Dims, s.Tags[0].Value = "BOOL", []int{33}, Value{Parts: slices.Repeat([]Value{{Text: "true"}}, 33)}
		}), ErrFormat},
		"33 BOOLs not read":       {unread(func(s *Snapshot) { s.Tags[0].Type, s.Tags[0].Dims = "BOOL", []int{33} }), nil},
		"another type than none":  {unread(func(s *Snapshot) { s.Tags[0].Type, s.Tags[0].Value.Unreadable.Code = "", CodeMismatch }), ErrFormat},
		"an empty fingerprint":    {func(s *Snapshot) { noted(nil)(s); s.Project.Fingerprint = "" }, ErrFormat},
		"half a fingerprint":      {func(s *Snapshot) { noted(nil)(s); s.Project.Fingerprint = "l5x1:" }, ErrFormat},
		"codes of no declaration": {func(s *Snapshot) { noted([]string{"a"})(s); s.Tags[0].Project.Outcome = outcomeNotDeclared }, ErrFormat},
		"an element not listed": {unread(func(s *Snapshot) {
			s.Tags[0].Dims, s.Tags[0].Value = []int{1}, Value{Parts: []Value{{Unreadable: &Unreadable{Code: CodeNotListed}}}}
		}), ErrFormat},
	}
	if strconv.IntSize == 64 {
		over := math.MaxInt32
		over++
		cases["a dimension more"] = struct {
			change func(*Snapshot)
			want   error
		}{dims(over), ErrFormat}
		cases["elements of a member more"] = struct {
			change func(*Snapshot)
			want   error
		}{elements(over), ErrFormat}
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			s := parsed(t, golden(t))
			tc.change(s)
			if err := contract(t, s); !errors.Is(err, tc.want) || tc.want == nil && err != nil {
				t.Errorf("%v, want %v", err, tc.want)
			}
		})
	}
	// The same from the side of the file.
	unreadable := `{"$unreadable": "size"}`
	note := func(n int) string {
		list := repeat(n, func(i int) string { return fmt.Sprintf(`"c%06d"`, i) })
		text := minimal("", minimalTag("T", `"type": "DINT", `, "0"))
		text = strings.Replace(text, `"types"`, `"project": {"fingerprint": "l5x1:0", "complete": true}, "types"`, 1)
		return strings.Replace(text, `"value"`, `"project": {"outcome": "compatible", "codes": [`+list+`]}, "value"`, 1)
	}
	for name, tc := range map[string]struct {
		text string
		want error
	}{
		"codes":            {note(256), nil},
		"codes more":       {note(257), ErrLimit},
		"a dimension":      {minimal("", minimalTag("T", `"type": "DINT", "dims": [2147483647], `, unreadable)), nil},
		"a dimension more": {minimal("", minimalTag("T", `"type": "DINT", "dims": [2147483648], `, unreadable)), ErrFormat},
		"elements":         {minimal(`{"name": "Y", "members": [{"name": "M", "type": "DINT", "elements": 2147483647}]}`, minimalTag("T", `"type": "Y", `, unreadable)), nil},
		"elements more":    {minimal(`{"name": "Y", "members": [{"name": "M", "type": "DINT", "elements": 2147483648}]}`, minimalTag("T", `"type": "Y", `, unreadable)), ErrFormat},
	} {
		if _, err := Parse(strings.NewReader(tc.text)); !errors.Is(err, tc.want) || tc.want == nil && err != nil {
			t.Errorf("a file with %s: %v, want %v", name, err, tc.want)
		}
	}
}

// A tag was read while the snapshot was taken: not before, not after, and not
// backwards. The writer and the parser say the same.
func TestTimesInOrder(t *testing.T) {
	moment := func(us int) time.Time { return time.Date(2026, 12, 31, 12, 0, 0, us*1000, time.UTC) }
	for name, tc := range map[string]struct {
		started, from, to, finished int
		ok                          bool
	}{
		"in order":            {1, 2, 3, 4, true},
		"at one time":         {1, 1, 1, 1, true},
		"to before from":      {1, 3, 2, 4, false},
		"before the start":    {2, 1, 3, 4, false},
		"after the end":       {1, 2, 4, 3, false},
		"ended before begun":  {4, 4, 4, 1, false},
		"outside and reverse": {2, 9, 1, 4, false},
	} {
		s := parsed(t, minimal("", minimalTag("T", `"type": "DINT", `, "0")))
		s.Started, s.Finished, s.Tags[0].From, s.Tags[0].To = moment(tc.started), moment(tc.finished), moment(tc.from), moment(tc.to)
		if err := contract(t, s); (err == nil) != tc.ok || err != nil && !errors.Is(err, ErrFormat) {
			t.Errorf("%s: written: %v", name, err)
		}
		text := minimal("", minimalTag("T", `"type": "DINT", `, "0"))
		for _, us := range []int{tc.started, tc.finished, tc.from, tc.to} { // as they are in the file
			text = strings.Replace(text, "2026-12-31T00:00:00.000000Z", moment(us).Format(timeLayout), 1)
		}
		if _, err := Parse(strings.NewReader(text)); (err == nil) != tc.ok || err != nil && !errors.Is(err, ErrFormat) {
			t.Errorf("%s: read: %v", name, err)
		}
	}
	// What the file cannot say decides nothing: neither parts of a
	// microsecond nor the steady clock that time.Now reads along.
	s := parsed(t, minimal("", minimalTag("T", `"type": "DINT", `, "0")))
	at(s, moment(1).Add(900*time.Nanosecond))
	s.Tags[0].To, s.Finished = moment(1).Add(100*time.Nanosecond), moment(1)
	if err := contract(t, s); err != nil {
		t.Error(err)
	}
}

// The clock of the computer is set while the tags are read. It is read once, so
// that the times stay in order and say how long it took.
func TestClockIsReadOnce(t *testing.T) {
	f := serve(t)
	passed := time.Duration(0)
	begin := time.Date(2026, 12, 31, 12, 0, 0, 1500, time.UTC)
	c := clock{begin, func() time.Duration { passed += 1100 * time.Nanosecond; return passed }}
	s, err := take(f.ctx, f.c, Options{Tags: []string{"Grid", "Named1", "Never"}}, c)
	must(t, err)
	must(t, contract(t, s))
	if s.Started.Before(begin.Truncate(time.Microsecond)) || !s.Finished.After(s.Started) || s.Finished.After(begin.Add(passed+time.Microsecond)) {
		t.Errorf("%v to %v, after %v", s.Started, s.Finished, passed)
	}
	// The clock that Take uses does not ask the computer again.
	n := newClock()
	if n.started != n.started.Round(0) {
		t.Error("the start has a steady clock of its own")
	}
	a, b, first := n.passed(), n.passed(), n.now()
	if last := n.later(); a < 0 || b < a || first.Before(inFile(n.started)) || last.Before(first) {
		t.Errorf("%v, then %v; %v, then %v", a, b, first, last)
	}
}

// A controller that has one structure under two spellings of its name: the file
// has one of them.
func TestOneSpellingOfAType(t *testing.T) {
	ts := logix.NewTagServer()
	for i, name := range []string{"Point", "POINT"} {
		x := templates()[0]
		x.ID, x.Name, x.Handle = uint16(0x300+i), name, uint16(0x3000+i)
		must(t, ts.AddTemplate(x))
		must(t, ts.AddStructTag([]string{"A", "B"}[i], x.ID))
	}
	ctx, c := attach(t, ts.Attach)
	s, err := Take(ctx, c, Options{Tags: []string{"B", "A"}})
	must(t, err)
	must(t, contract(t, s))
	if len(s.Types) != 1 || s.Tags[0].Type != s.Types[0].Name || s.Tags[1].Type != s.Types[0].Name || s.Tags[1].State() != StateRead {
		t.Errorf("%+v", s)
	}
}

// leaves collects everything in v that can be set.
func leaves(v reflect.Value, out *[]reflect.Value) {
	if v.Type() == reflect.TypeFor[time.Time]() {
		*out = append(*out, v)
		return
	}
	switch v.Kind() {
	case reflect.Struct:
		for i := range v.NumField() {
			leaves(v.Field(i), out)
		}
	case reflect.Slice:
		*out = append(*out, v)
		for i := range v.Len() {
			leaves(v.Index(i), out)
		}
	case reflect.Pointer:
		*out = append(*out, v)
		if !v.IsNil() {
			leaves(v.Elem(), out)
		}
	default:
		*out = append(*out, v)
	}
}

var odd = struct {
	texts   []string
	numbers []int64
}{
	[]string{"", " ", "0", "-0", "1", "+1", "01", "1e3", "NaN", "NaN:7FC00001", "nan:7fc00001", "+Inf", "true", "$", "$$", "$0", "$0d", "$0D", "$[", "$[41]", "$[00]", "$[-1:]", "$[-1:41]", "$[5:41]", `"`, `\`, "<&>", "\x7f", "é", "\x00",
		"DINT", "dint", "BOOL", "STRING", "REAL", "Point", "point", "Shape", "Named", "X", "T", "T[1]", "T[01]", "T.X", "T.3", "Program:Main", "Program:Main.Step", "compatible", "excluded", "not-declared", "l5x1:0",
		CodeRefused, CodeNotListed, CodeNoMember, CodeSystem, CodeType, CodeSize, CodeMismatch, strings.Repeat("a", 40), strings.Repeat("a", 41), strings.Repeat("b", 1024), strings.Repeat("b", 1025)},
	[]int64{0, 1, 2, 3, 4, 32, 255, 256, 257, 65535, 65536, math.MaxInt32, math.MaxInt32 + 1, math.MaxUint32, math.MaxInt64, -1, math.MinInt64},
}

// mutate changes s at places and to values that the octets choose, four for
// each change.
func mutate(s *Snapshot, b []byte) {
	for ; len(b) >= 4; b = b[4:] {
		var all []reflect.Value
		leaves(reflect.ValueOf(s).Elem(), &all)
		v, pick := all[int(binary.LittleEndian.Uint16(b))%len(all)], int(b[2])<<8|int(b[3])
		if v.Type() == reflect.TypeFor[time.Time]() {
			v.Set(reflect.ValueOf(s.Started.Add(time.Duration(pick%5-2) * 700 * time.Nanosecond)))
			continue
		}
		switch v.Kind() {
		case reflect.String:
			v.SetString(odd.texts[pick%len(odd.texts)])
		case reflect.Bool:
			v.SetBool(!v.Bool())
		case reflect.Int:
			v.SetInt(odd.numbers[pick%len(odd.numbers)])
		case reflect.Uint8, reflect.Uint16, reflect.Uint32:
			v.SetUint(uint64(pick) & (1<<v.Type().Bits() - 1))
		case reflect.Pointer:
			if v.IsNil() {
				v.Set(reflect.New(v.Type().Elem()))
			} else {
				v.SetZero()
			}
		case reflect.Slice:
			switch n := v.Len(); {
			case pick%4 == 0:
				v.SetZero()
			case pick%4 == 1 || n == 0:
				v.Set(reflect.Append(v, reflect.Zero(v.Type().Elem())))
			case pick%4 == 2:
				v.Set(reflect.Append(v, v.Index(pick/4%n)))
			default:
				v.Set(v.Slice(0, n-1))
			}
		default:
			panic(v.Kind()) // a field of a new kind needs a case here
		}
	}
}

// bases are the snapshots that are changed: the one of the test controller, and
// a small one in which a change more often is one that can be written.
func bases(t testing.TB) []string {
	small := minimal(`{"name": "Y", "members": [{"name": "M", "type": "STRING"}, {"name": "N", "type": "INT", "elements": 1}]}`,
		minimalTag("A", `"type": "DINT", "dims": [2, 3], `, `{"$unreadable": "size"}`)+","+minimalTag("B", `"type": "Y", `, `{"M": "a", "N": [1]}`)+","+minimalTag("C", `"type": "LREAL", `, `"0"`)+","+minimalTag("D", ``, `{"$unreadable": "refused", "status": "0x08"}`))
	small = strings.Replace(small, `"types"`, `"project": {"fingerprint": "l5x1:0", "complete": true}, "types"`, 1)
	small = strings.ReplaceAll(small, `"value"`, `"project": {"outcome": "indeterminate", "codes": ["constant"]}, "value"`)
	return []string{golden(t), small}
}

// toItself compares a snapshot with itself: nothing differs, and it is equal
// only when everything is known.
func toItself(t testing.TB, s *Snapshot) {
	t.Helper()
	known := true
	for i := range s.Tags {
		known = known && s.Tags[i].State() == StateRead && s.Tags[i].Access != logix.AccessUnknown
	}
	if r := compared(t, s, s); r.Values == ValuesChanged || r.Schema == SchemaIncompatible || (r.Outcome == OutcomeEqual) != known {
		t.Fatalf("%+v, and everything known is %t", r, known)
	}
}

// Whatever a program puts in a snapshot: it is refused, or comes back.
func TestWhatIsWrittenIsRead(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	const rounds = 8000
	written, texts := 0, bases(t)
	for i := range rounds {
		b := make([]byte, 4*(1+r.IntN(2)))
		for i := range b {
			b[i] = byte(r.Uint32())
		}
		s := parsed(t, texts[i%len(texts)])
		mutate(s, b)
		if contract(t, s) == nil {
			written++
			toItself(t, s)
		} else if r, err := Compare(s, s); err == nil || r != nil {
			t.Fatalf("refused by Write, and compared: %+v", r)
		}
	}
	t.Logf("%d of %d written", written, rounds)
	if written < rounds/20 {
		t.Errorf("only %d of %d were written: this shows little", written, rounds)
	}
}

func FuzzWrite(f *testing.F) {
	texts := bases(f)
	f.Add([]byte{0, 0, 0, 0})
	f.Add([]byte{1, 0, 0, 1, 9, 0, 0, 2, 30, 0, 1, 1})
	f.Fuzz(func(t *testing.T, b []byte) {
		s := parsed(t, texts[len(b)/4%len(texts)])
		mutate(s, b[:min(len(b), 64)])
		if contract(t, s) == nil {
			toItself(t, s)
		}
	})
}
