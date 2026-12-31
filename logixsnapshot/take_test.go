// SPDX-License-Identifier: MIT

package logixsnapshot

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"math"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/client"
	"github.com/otfabric/go-ethernetip/logix"
	"github.com/otfabric/go-ethernetip/logixsim"
	"github.com/otfabric/go-ethernetip/server"
)

// Every value comes back with its bits, through the controller and the file.
func TestLossless(t *testing.T) {
	f := serve(t)
	le := binary.LittleEndian
	for _, tc := range []struct {
		tag  string
		data []byte
		text string
	}{
		{"A_BOOL", []byte{0xFF}, "true"}, {"A_BOOL", []byte{0}, "false"},
		{"A_SINT", []byte{0x80}, "-128"}, {"A_INT", le.AppendUint16(nil, 0x8000), "-32768"},
		{"A_DINT", le.AppendUint32(nil, 0x80000000), "-2147483648"},
		{"A_LINT", le.AppendUint64(nil, 1<<63), "-9223372036854775808"},
		{"A_LINT", le.AppendUint64(nil, 1<<53+1), "9007199254740993"}, // lost as a 64-bit float
		{"A_USINT", []byte{0xFF}, "255"}, {"A_UINT", le.AppendUint16(nil, 0xFFFF), "65535"},
		{"A_UDINT", le.AppendUint32(nil, math.MaxUint32), "4294967295"},
		{"A_DWORD", le.AppendUint32(nil, 0x80000001), "2147483649"},
		{"A_ULINT", le.AppendUint64(nil, math.MaxUint64), "18446744073709551615"},
		{"A_REAL", le.AppendUint32(nil, math.Float32bits(0.1)), "0.1"},
		{"A_REAL", le.AppendUint32(nil, 1), "1e-45"}, {"A_REAL", le.AppendUint32(nil, 0x7F7FFFFF), "3.4028235e+38"},
		{"A_REAL", le.AppendUint32(nil, 0x80000000), "-0"},
		{"A_REAL", le.AppendUint32(nil, 0x7F800000), "+Inf"}, {"A_REAL", le.AppendUint32(nil, 0xFF800000), "-Inf"},
		{"A_REAL", le.AppendUint32(nil, 0x7FC00000), "NaN:7FC00000"}, {"A_REAL", le.AppendUint32(nil, 0xFF800001), "NaN:FF800001"},
		{"A_LREAL", le.AppendUint64(nil, math.Float64bits(0.1)), "0.1"}, {"A_LREAL", le.AppendUint64(nil, 1), "5e-324"},
		{"A_LREAL", le.AppendUint64(nil, 1<<63), "-0"}, {"A_LREAL", le.AppendUint64(nil, 0x7FF0000000000001), "NaN:7FF0000000000001"},
		{"A_LREAL", le.AppendUint64(nil, math.Float64bits(math.Inf(-1))), "-Inf"},
	} {
		typ := strings.TrimPrefix(tc.tag, "A_")
		f.set(t, tc.tag, logix.Value{Type: atoms[typ], Count: 1, Data: tc.data}, nil)
		s := f.take(t, tc.tag)
		if g := s.Tags[0]; g.Value.Text != tc.text || g.Type != typ || g.State() != StateRead || g.Dims != nil {
			t.Errorf("%s %x: %+v, want %s", tc.tag, tc.data, g, tc.text)
		}
		again, err := Parse(bytes.NewReader(file(t, s)))
		if err != nil || !reflect.DeepEqual(s, again) {
			t.Errorf("%s: %+v read back as %+v, %v", tc.text, s, again, err)
		}
	}
}

func TestStrings(t *testing.T) {
	raw := func(n uint32, data string) []byte {
		b := binary.LittleEndian.AppendUint32(nil, n)
		return append(append(b, data...), make([]byte, 84-len(data))...)
	}
	f := serve(t)
	for _, tc := range []struct {
		data []byte
		text string
	}{
		{raw(0, ""), ""}, {raw(6, "Pump A"), "Pump A"}, {raw(82, strings.Repeat("x", 82)), strings.Repeat("x", 82)},
		{raw(5, "a$\r\xC3\""), `a$$$0D$C3"`}, {raw(2, "ab\x00cd"), "ab$[006364]"}, {raw(0, "[1]"), "$[5B315D]"},
		{raw(2, "$["), "$$["}, {raw(83, "ab"), "$[83:6162]"}, {raw(math.MaxUint32, ""), "$[-1:]"}, {raw(3, "a"), "a$00$00"},
	} {
		f.set(t, "Text", logix.Value{Handle: logix.StringHandle, Count: 1, Data: tc.data}, nil)
		s := f.take(t, "text")
		g := s.Tags[0]
		if g.Name != "Text" || g.Type != typeString || g.Value.Text != tc.text {
			t.Errorf("%q: %+v, want %q", tc.data, g, tc.text)
		}
		if b, ok := stringOctets(tc.text); !ok || !bytes.Equal(b, tc.data) {
			t.Errorf("%q gives %x, want %x", tc.text, b, tc.data)
		}
		file(t, s)
	}
	for _, bad := range []string{"$", "$1", "$zz", "$0d", "$[", "$[00]", "$[zz]", "$[41", "a$[-1:]", "$[5:41]", "$[x:41]", "\r", strings.Repeat("x", 83), "$[" + strings.Repeat("41", 83) + "]"} {
		if validText(typeString, bad) {
			t.Errorf("%q is a STRING", bad)
		}
	}
}

// point returns the octets of a Point; the padding is not zero, and is not in
// the file.
func point(x uint64, bits byte, y float32) []byte {
	b := binary.LittleEndian.AppendUint64(nil, x)
	b = append(b, bits, 0xAA, 0xBB, 0xCC)
	return binary.LittleEndian.AppendUint32(b, math.Float32bits(y))
}

func shape(n byte) []byte {
	b := append(point(1<<60, 0x01, 1.5), point(2, 0x20, float32(math.Inf(1)))...)
	b = append(append(b, point(3, 0x21, 0)...), 0x01, 0, 0, 0x80)
	return append(b, n, 0, 0xFF, 0xFF)
}

func (f *fixture) fill(t testing.TB) {
	f.set(t, "Shape1", logix.Value{Handle: 0x2010, Count: 1, Data: shape(7)}, nil)
	f.set(t, "Shapes", logix.Value{Handle: 0x2010, Count: 4, Data: slices.Concat(shape(0), shape(1), shape(2), shape(3))}, nil)
	name, err := logix.Strings("Line 1")
	must(t, err)
	f.set(t, "Named1", logix.Value{Handle: 0x2020, Count: 1, Data: append(name.Data, point(9, 0x20, -2)...)}, nil)
	v, err := logix.Ints(cip.TypeINT, 0, 1, 2, 10, 11, 12)
	f.set(t, "Grid", v, err)
	f.set(t, "Bits", logix.Value{Type: cip.TypeDWORD, Count: 2, Data: []byte{1, 0, 0, 0x80, 0, 0, 0, 0x40}}, nil)
	v, err = logix.Ints(cip.TypeDINT, -5)
	f.set(t, "Program:Main.Step", v, err)
}

var update = os.Getenv("UPDATE_GOLDEN") != ""

// The whole file, with nested structures and arrays, what is not there and
// what has no form. It is version 1: a change of it is a new version.
func TestFile(t *testing.T) {
	f := serve(t)
	f.fill(t)
	tags := []string{"shapes", "NAMED1", "Shape1.points[1].On", "grid", "Bits", "program:main.step", "Hidden", "Fixed", "Clock", "Shape1.Nope", "Shape1.Points[2]"}
	s := at(f.take(t, tags...), time.Date(2026, 12, 31, 23, 59, 59, 1000, time.UTC))
	got := file(t, s)
	const golden = "testdata/shapes.json"
	if update {
		must(t, os.WriteFile(golden, got, 0o600))
	}
	want, err := os.ReadFile(golden)
	must(t, err)
	if !bytes.Equal(got, want) {
		t.Errorf("another file than %s:\n%s", golden, got)
	}
	// The same state in another order of the names is the same file.
	slices.Reverse(tags)
	if again := file(t, at(f.take(t, tags...), s.Started)); !bytes.Equal(again, got) {
		t.Errorf("another file for the same tags:\n%s", again)
	}
	states := map[State]int{}
	for i := range s.Tags {
		states[s.Tags[i].State()]++
	}
	if want := map[State]int{StateRead: 7, StateUnreadable: 3, StateNotListed: 1}; !reflect.DeepEqual(states, want) {
		t.Errorf("states %v, want %v", states, want)
	}
	if _, ok := s.Tag("PROGRAM:MAIN.STEP"); !ok {
		t.Error("a tag is not found without regard to case")
	}
	if _, ok := s.Tag("Nope"); ok {
		t.Error("a tag that is not there is found")
	}
}

// What is read by member has the same values as what is read as a whole, and a
// member without access holds back only itself.
func TestByMember(t *testing.T) {
	f := serve(t)
	f.fill(t)
	whole := f.take(t, "Shapes")
	must(t, f.ts.SetMemberAccess(idPoint, "Off", logix.AccessNone))
	parts := f.take(t, "Shapes", "Shape1.Centre.Y")
	g, _ := parts.Tag("Shapes")
	if g.State() != StatePartial {
		t.Fatalf("state %s", g.State())
	}
	file(t, parts)
	r := compared(t, whole, &Snapshot{Started: parts.Started, Finished: parts.Finished, Types: parts.Types, Tags: []Tag{*g}})
	if len(r.Tags[0].Differences) != 4*3 || r.Outcome != OutcomeIndeterminate || r.Tags[0].Outcome != OutcomeUnreadable || r.Schema != SchemaCompatible || r.Values != ValuesIndeterminate {
		t.Errorf("%+v", r)
	}
	if d := r.Tags[0].Differences[0]; d != (Difference{DiffUnreadable, "Shapes[0,0].Points[0].Off", "false", "refused 0x0F"}) {
		t.Errorf("%+v", d)
	}
}

// A type that the manual does not allow as a whole is asked for by member only.
func TestWholeOnlyWhereAllowed(t *testing.T) {
	f := serve(t)
	asked := map[string]bool{}
	_, err := Take(f.ctx, doer{Doer: f.c, do: nothing, several: func(tag string, _ *cip.Response) { asked[tag] = true }}, Options{Tags: []string{"Named1", "Shape1"}})
	must(t, err)
	want := map[string]bool{"Shape1": true, "Named1.Name": true, "Named1.At.X": true, "Named1.At.On": true, "Named1.At.Off": true, "Named1.At.Y": true}
	if !reflect.DeepEqual(asked, want) {
		t.Errorf("asked for %v", asked)
	}
}

func TestObservedTimes(t *testing.T) {
	f := serve(t)
	f.ts.Intercept(func(_ context.Context, _ logix.TagRequest, next func() cip.Response) cip.Response {
		time.Sleep(2 * time.Millisecond)
		return next()
	})
	before := time.Now().Add(-time.Microsecond)
	s := f.take(t, "Grid", "Hidden")
	g, h := s.Tags[0], s.Tags[1]
	if s.Started.Before(before) || g.From.Before(s.Started) || g.To.Sub(g.From) < 2*time.Millisecond || s.Finished.Before(g.To) || h.From != s.Started || h.To.Before(h.From) {
		t.Errorf("%v: %v to %v, %v to %v, %v", s.Started, g.From, g.To, h.From, h.To, s.Finished)
	}
}

// A change of the tags, of the identity or of the connection while the values
// are read leaves no snapshot.
func TestChangedMeanwhile(t *testing.T) {
	f := serve(t)
	n := 0
	id := cip.Identity{VendorID: 1, SerialNumber: 1, ProductName: "A"}
	identity := func(serial uint32) (cip.Response, error) {
		id.SerialNumber = serial
		b, err := id.AppendAttributes(nil)
		return cip.Response{Data: b}, err
	}
	for name, d := range map[string]client.Doer{
		"mark": doer{Doer: f.c, do: func(_ context.Context, req cip.Request) (r cip.Response, err error, done bool) {
			if to(req, 0xAC) {
				if n++; n == 2 {
					must(t, f.ts.AddTag("New", cip.TypeDINT))
				}
			}
			return r, nil, false
		}},
		"mark gone": doer{Doer: f.c, do: func(_ context.Context, req cip.Request) (r cip.Response, err error, done bool) {
			if to(req, 0xAC) {
				if n++; n == 2 {
					r, err = refuse(cip.StatusPathDestinationUnknown)
					return r, err, true
				}
			}
			return r, nil, false
		}},
		"identity": doer{Doer: f.c, do: func(_ context.Context, req cip.Request) (r cip.Response, err error, done bool) {
			if !to(req, cip.ClassIdentity) {
				return r, nil, false
			}
			n++
			r, err = identity(uint32(n))
			return r, err, true
		}},
		"identity gone": doer{Doer: f.c, do: func(_ context.Context, req cip.Request) (r cip.Response, err error, done bool) {
			if !to(req, cip.ClassIdentity) {
				return r, nil, false
			}
			if n++; n == 2 {
				r, err = refuse(cip.StatusServiceNotSupported)
			} else {
				r, err = identity(1)
			}
			return r, err, true
		}},
		"connection": &reopened{doer: doer{Doer: f.c, do: nothing}},
	} {
		n = 0
		if s, err := Take(f.ctx, d, Options{Tags: []string{"Grid"}}); !errors.Is(err, logix.ErrChanged) || s != nil {
			t.Errorf("%s: %v, %v", name, s, err)
		}
	}
}

// reopened is a client with another session each time it is asked.
type reopened struct {
	doer
	n uint32
}

func (r *reopened) Session() uint32 { r.n += 100; return r.n }

// Without class 0xAC, an identity or the external access, the snapshot says so.
func TestWhatIsNotTold(t *testing.T) {
	f := serve(t)
	d := doer{Doer: f.c, do: func(_ context.Context, req cip.Request) (r cip.Response, err error, done bool) {
		if to(req, 0xAC) || to(req, cip.ClassIdentity) || req.Service == cip.ServiceGetInstanceAttributeList && len(req.Data) > 8 {
			r, err = refuse(cip.StatusServiceNotSupported)
			return r, err, true
		}
		return r, nil, false
	}}
	s, err := Take(f.ctx, d, Options{Tags: []string{"Grid"}})
	must(t, err)
	if s.ChangesTold || s.Controller != nil || s.Tags[0].Access != logix.AccessUnknown || s.Tags[0].State() != StateRead {
		t.Errorf("%+v", s)
	}
	if b := file(t, s); !bytes.Contains(b, []byte(`"changes": "not-told"`)) || bytes.Contains(b, []byte(`"controller"`)) {
		t.Errorf("%s", b)
	}
}

// A refusal is of one tag. What does not come from the controller ends the
// snapshot.
func TestRefusalsAndFailures(t *testing.T) {
	f := serve(t)
	list := func(req cip.Request, program string) bool {
		s, ok := req.Path[0].(cip.SymbolSegment)
		return req.Service == cip.ServiceGetInstanceAttributeList && (program == "" && !ok || ok && strings.EqualFold(s.Name, program))
	}
	lost := errors.New("lost")
	for name, tc := range map[string]struct {
		do    func(cip.Request) bool
		st    cip.GeneralStatus
		ext   []uint16
		err   error
		tag   string
		state string
	}{
		"list":            {do: func(r cip.Request) bool { return list(r, "") }, st: 0x0F, tag: "Grid", state: "refused 0x0F"},
		"program":         {do: func(r cip.Request) bool { return list(r, "Program:Main") }, st: 0xFF, ext: []uint16{0x2105}, tag: "Program:Main.Step", state: "refused 0xFF/0x2105"},
		"no such program": {do: func(cip.Request) bool { return false }, tag: "Program:Other.Step", state: "not-listed"},
		"template":        {do: func(r cip.Request) bool { return to(r, cip.ClassTemplate) }, st: 0x05, tag: "Shape1", state: "refused 0x05"},
		"route":           {do: func(r cip.Request) bool { return list(r, "") }, st: cip.StatusConnectionFailure, ext: []uint16{0x0204}, tag: "Grid"},
		"lost list":       {do: func(r cip.Request) bool { return list(r, "") }, err: lost, tag: "Grid"},
		"lost program":    {do: func(r cip.Request) bool { return list(r, "Program:Main") }, err: lost, tag: "Program:Main.Step"},
		"lost template":   {do: func(r cip.Request) bool { return to(r, cip.ClassTemplate) }, err: lost, tag: "Shape1"},
		"lost identity":   {do: func(r cip.Request) bool { return to(r, cip.ClassIdentity) }, err: lost, tag: "Grid"},
		"lost mark":       {do: func(r cip.Request) bool { return to(r, 0xAC) }, err: lost, tag: "Grid"},
	} {
		d := doer{Doer: f.c, do: func(_ context.Context, req cip.Request) (r cip.Response, err error, done bool) {
			if !tc.do(req) {
				return r, nil, false
			}
			if tc.err != nil {
				return r, tc.err, true
			}
			r, err = refuse(tc.st, tc.ext...)
			return r, err, true
		}}
		s, err := Take(f.ctx, d, Options{Tags: []string{tc.tag, "Text"}})
		if tc.state == "" {
			if err == nil || s != nil || tc.err != nil && !errors.Is(err, tc.err) {
				t.Errorf("%s: %v, %v", name, s, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		g, _ := s.Tag(tc.tag)
		if got := g.Value.summary(); got != tc.state {
			t.Errorf("%s: %s, want %s", name, got, tc.state)
		}
		file(t, s)
	}
}

func TestRefusedValues(t *testing.T) {
	f := serve(t)
	s, err := Take(f.ctx, doer{Doer: f.c, do: nothing, several: func(tag string, r *cip.Response) {
		if tag == "Grid" || tag == "Named1.At.X" {
			*r = cip.Response{Service: r.Service, Status: cip.StatusResourceUnavailable}
		}
	}}, Options{Tags: []string{"Grid", "Named1", "A_DINT"}})
	must(t, err)
	grid, _ := s.Tag("Grid")
	named, _ := s.Tag("Named1")
	if grid.State() != StateUnreadable || grid.Type != "INT" || named.State() != StatePartial {
		t.Errorf("%+v, %+v", grid, named)
	}
	if b := file(t, s); !bytes.Contains(b, []byte(`"X": {"$unreadable": "refused", "status": "0x02"}`)) {
		t.Errorf("%s", b)
	}
}

func TestTakeInvalid(t *testing.T) {
	f := serve(t)
	many := make([]string, MaxTags+1)
	for i := range many {
		many[i] = "A"
	}
	for name, tc := range map[string]struct {
		d    client.Doer
		tags []string
		err  error
	}{
		"no doer": {nil, []string{"Grid"}, ethernetip.ErrInvalidOption}, "no tag": {f.c, nil, ethernetip.ErrInvalidOption},
		"name": {f.c, []string{"1x"}, ethernetip.ErrInvalidOption}, "bit": {f.c, []string{"A_DINT.3"}, ethernetip.ErrInvalidOption},
		"twice": {f.c, []string{"Grid[1,2]", "grid[01,2]"}, ethernetip.ErrInvalidOption}, "tags": {f.c, many, ErrLimit},
		"a BOOL of an array": {f.c, []string{"Bits[3]"}, ethernetip.ErrInvalidOption},
	} {
		if s, err := Take(f.ctx, tc.d, Options{Tags: tc.tags}); !errors.Is(err, tc.err) || s != nil {
			t.Errorf("%s: %v, %v", name, s, err)
		}
	}
	ctx, cancel := context.WithCancel(f.ctx)
	cancel()
	if _, err := Take(ctx, f.c, Options{Tags: []string{"Grid"}}); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled: %v", err)
	}
}

func TestNames(t *testing.T) {
	f := serve(t)
	f.fill(t)
	for name, want := range map[string]string{
		"grid[1,2]": "12", "shape1.count[1]": "-1", "SHAPES[1,0].COUNT[0]": "2", "shape1.points[0].x": "1152921504606846976",
		"Grid[2,0]": "no-member", "Grid[1]": "no-member", "Grid.X": "no-member", "Shape1[0]": "no-member", "Shapes.Count": "no-member",
		"Shape1.Points.X": "no-member", "A_DINT[0]": "no-member", "Program:Main.Nope": "not-listed",
	} {
		if got := f.one(t, name); got.Value.summary() != want {
			t.Errorf("%s: %s, want %s", name, got.Value.summary(), want)
		}
	}
	if g := f.one(t, "shapes[1,1]"); g.Name != "Shapes[1,1]" || g.Type != "Shape" || g.Dims != nil || g.Value.Parts[3].Parts[0].Text != "3" {
		t.Errorf("%+v", g)
	}
	if g := f.one(t, "shape1.FLAGS"); !slices.Equal(g.Dims, []int{32}) || g.Value.Parts[31].Text != "true" || g.Value.Parts[30].Text != "false" {
		t.Errorf("%+v", g)
	}
}

// Templates that contradict themselves, are above a limit or have no form.
func TestHostileTemplates(t *testing.T) {
	member := func(m ...logix.Member) []logix.Member { return m }
	dint := atom("A", cip.TypeDINT, 0, 0)
	ts := logix.NewTagServer()
	want := map[string]string{}
	add := func(id uint16, name, state string, size uint32, ms []logix.Member) {
		must(t, ts.AddTemplate(logix.Template{ID: id, Name: name, Handle: id, Size: size, Members: ms}))
		tag := "T" + strings.ReplaceAll(name, " ", "_")
		must(t, ts.AddStructTag(tag, id))
		want[tag] = state
	}
	add(0x300, "Fine", "read", 4, member(dint))
	add(0x301, "Twice", "type", 8, member(dint, atom("a", cip.TypeDINT, 0, 4)))
	add(0x302, "Time", "type", 8, member(atom("T", cip.TypeLTIME, 0, 0)))
	add(0x303, "Overlap", "read", 8, member(dint, atom("B", cip.TypeDINT, 0, 2)))
	add(0x304, "Sint", "type", 4, member(dint))
	add(0x305, "Odd name", "read", 4, member(dint))
	add(0x306, "Odd", "type", 4, member(logix.Member{Name: "A B", Type: dint.Type}))
	must(t, ts.AddTemplate(logix.Template{ID: 0x307, Name: "fine", Handle: 0x307, Size: 8, Members: member(atom("B", cip.TypeLINT, 0, 0))}))
	must(t, ts.AddStructTag("TOther", 0x307))
	want["TOther"] = "type"
	ctx, c := attach(t, ts.Attach)
	names := []string{}
	for n := range want {
		names = append(names, n)
	}
	// "TFine" comes before "TOther" only when it is named first.
	slices.Sort(names)
	s, err := Take(ctx, c, Options{Tags: names})
	must(t, err)
	file(t, s)
	for n, w := range want {
		g, _ := s.Tag(n)
		if got := string(g.State()); got != w && g.Value.summary() != w {
			t.Errorf("%s: %s, %+v, want %s", n, got, g.Value.Unreadable, w)
		}
	}
}

func TestTooManyValues(t *testing.T) {
	ts := logix.NewTagServer()
	must(t, ts.AddTag("Big", cip.TypeSINT, MaxValues+1))
	must(t, ts.AddTag("Long", cip.TypeSINT, 70000))
	ctx, c := attach(t, ts.Attach)
	must(t, ts.AddTag("Bits", cip.TypeBOOL, 32*8193))
	// Four arrays that one request can name, and that are more together.
	parts := []string{"P0", "P1", "P2", "P3", "P4"}
	for _, p := range parts {
		must(t, ts.AddTag(p, cip.TypeSINT, 65535))
	}
	if s, err := Take(ctx, c, Options{Tags: parts}); !errors.Is(err, ErrLimit) || s != nil {
		t.Errorf("%v", err)
	}
	// What cannot be asked for is one value, and holds back nothing.
	s, err := Take(ctx, c, Options{Tags: append(parts[:3:3], "Big", "Bits", "Long", "Long[69999]")})
	must(t, err)
	must(t, contract(t, s))
	got := map[string]string{}
	for i := range s.Tags {
		got[s.Tags[i].Name] = s.Tags[i].Value.summary()
	}
	want := map[string]string{"P0": "read", "P1": "read", "P2": "read", "Big": "size", "Bits": "size", "Long": "size", "Long[69999]": "0"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
}

// Values are counted as docs/SNAPSHOT.md says, before they are read: the
// largest snapshot that can be written can be taken.
func TestCountOfValues(t *testing.T) {
	ts := logix.NewTagServer()
	must(t, ts.AddTemplate(logix.Template{ID: 0x300, Name: "Four", Handle: 1, Size: 4, Members: []logix.Member{
		atom("A", cip.TypeSINT, 0, 0), atom("B", cip.TypeSINT, 0, 1), atom("C", cip.TypeSINT, 0, 2), atom("D", cip.TypeSINT, 0, 3)}}))
	must(t, ts.AddStructTag("S", 0x300, (MaxValues-2)/5))
	must(t, ts.AddStructTag("T", 0x300, (MaxValues-2)/5+1))
	must(t, ts.AddTag("X", cip.TypeSINT))
	ctx, c := attach(t, ts.Attach)
	s, err := Take(ctx, c, Options{Tags: []string{"S", "X"}})
	must(t, err)
	if s.Tags[0].State() != StateRead || s.Tags[1].State() != StateRead {
		t.Errorf("%s, %s", s.Tags[0].State(), s.Tags[1].State())
	}
	must(t, contract(t, s))
	if _, err := Take(ctx, c, Options{Tags: []string{"T"}}); !errors.Is(err, ErrLimit) {
		t.Errorf("one more: %v", err)
	}
}

// With a project the snapshot has its fingerprint and an outcome for each tag,
// from the simulated controller of that project.
func TestProject(t *testing.T) {
	p := project(t, "../testdata/l5x/otfabric_demo_controller.L5X")
	sim, err := logixsim.New(p)
	must(t, err)
	ctx, c := attach(t, sim.Attach, server.WithIdentity(sim.Identity()))
	s, err := Take(ctx, c, Options{Tags: []string{"LineSpeed", "Pump", "Fans", "Secret", "Label", "Program:Main.LineSpeed", "PumpSpeed", "Nope"}, Project: p})
	must(t, err)
	b := file(t, s)
	if s.Project == nil || !s.Project.Complete || !strings.HasPrefix(s.Project.Fingerprint, "l5x1:") || s.Controller == nil {
		t.Errorf("%s", b)
	}
	got := map[string]string{}
	for _, g := range s.Tags {
		got[g.Name] = string(g.State()) + " " + g.Project.Outcome + " " + strings.Join(g.Project.Codes, ",")
	}
	want := map[string]string{
		"LineSpeed": "read indeterminate constant", "Label": "read indeterminate constant", "Program:Main.LineSpeed": "read indeterminate constant",
		"Pump": "read indeterminate constant,member-access", "Fans": "read indeterminate constant,member-access",
		"PumpSpeed": "read indeterminate alias-target,constant", "Secret": "not-listed indeterminate missing", "Nope": "not-listed not-declared ",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%v\nwant %v", got, want)
	}
	// Another project beside the same controller: the values are as they are, and
	// the outcome is noted.
	other, err := Take(ctx, c, Options{Tags: []string{"LineSpeed"}, Project: project(t, "../testdata/l5x/ra_logix_cicd_controller_v36.L5X")})
	must(t, err)
	if r := compared(t, s, other); r.Project != RelationDifferent || r.Identity != RelationSame {
		t.Errorf("%+v", r)
	}
}

// A value of another type or size than the controller lists is not taken for
// one, and what is no answer to a value ends the snapshot.
func TestAnswers(t *testing.T) {
	f := serve(t)
	f.fill(t)
	answer := func(change func(*cip.Response)) doer {
		return doer{Doer: f.c, do: nothing, several: func(tag string, r *cip.Response) {
			if tag == "Grid" {
				change(r)
			}
		}}
	}
	for name, d := range map[string]doer{
		"another type":  answer(func(r *cip.Response) { r.Data = append([]byte{0xC7, 0}, r.Data[2:]...) }),
		"an element of": answer(func(r *cip.Response) { r.Data = r.Data[:len(r.Data)-2] }),
		"half of one":   answer(func(r *cip.Response) { r.Data = r.Data[:len(r.Data)-1] }),
		"nothing":       answer(func(r *cip.Response) { r.Data = nil }),
	} {
		s, err := Take(f.ctx, d, Options{Tags: []string{"Grid", "A_DINT"}})
		must(t, err)
		g, _ := s.Tag("Grid")
		if other, _ := s.Tag("A_DINT"); g.Value.summary() != CodeMismatch || other.State() != StateRead {
			t.Errorf("%s: %+v, %+v", name, g, other)
		}
		file(t, s)
	}
	// Where packets are refused, each value is asked for by itself.
	_, refused := refuse(cip.StatusServiceNotSupported)
	s, err := Take(f.ctx, doer{Doer: f.c, do: nothing, packet: refused}, Options{Tags: []string{"Grid", "Shape1"}})
	must(t, err)
	if r := compared(t, f.take(t, "Grid", "Shape1"), s); r.Outcome != OutcomeEqual {
		t.Errorf("%+v", r)
	}
	lost := errors.New("lost")
	if s, err := Take(f.ctx, doer{Doer: f.c, do: nothing, packet: lost}, Options{Tags: []string{"Grid"}}); !errors.Is(err, lost) || s != nil {
		t.Errorf("%v", err)
	}
	if s, err := Take(f.ctx, doer{Doer: f.c, packet: refused, do: func(_ context.Context, req cip.Request) (r cip.Response, err error, done bool) {
		return r, lost, req.Service == cip.ServiceReadTag
	}}, Options{Tags: []string{"Grid"}}); !errors.Is(err, lost) || s != nil {
		t.Errorf("%v", err)
	}
	bad := doer{Doer: f.c, do: func(_ context.Context, req cip.Request) (r cip.Response, err error, done bool) {
		return r, nil, to(req, cip.ClassIdentity)
	}}
	if s, err := Take(f.ctx, bad, Options{Tags: []string{"Grid"}}); !errors.Is(err, ethernetip.ErrProtocol) || s != nil {
		t.Errorf("an identity of nothing: %v", err)
	}
}

// What fails only at the end leaves no snapshot either.
func TestFailsAtTheEnd(t *testing.T) {
	f := serve(t)
	lost := errors.New("lost")
	for _, class := range []cip.Class{0xAC, cip.ClassIdentity} {
		n := 0
		d := doer{Doer: f.c, do: func(_ context.Context, req cip.Request) (r cip.Response, err error, done bool) {
			if to(req, class) {
				n++
			}
			return r, lost, n == 2 && to(req, class)
		}}
		if s, err := Take(f.ctx, d, Options{Tags: []string{"Grid"}}); !errors.Is(err, lost) || s != nil {
			t.Errorf("class %#x: %v, %v", class, s, err)
		}
	}
}

// A place that two members have, or that is outside of the structure, is not
// taken apart by the offsets: the members are asked for by name.
func TestLayoutClear(t *testing.T) {
	dint, host := atom("A", cip.TypeDINT, 0, 0), atom("ZZZZZZZZZZT0", cip.TypeSINT, 0, 4)
	for name, tc := range map[string]struct {
		size  uint32
		ms    []logix.Member
		clear bool
	}{
		"one":               {4, []logix.Member{dint}, true},
		"with a bit":        {8, []logix.Member{dint, host, atom("B", cip.TypeBOOL, 7, 4)}, true},
		"over another":      {8, []logix.Member{dint, atom("B", cip.TypeDINT, 0, 2)}, false},
		"outside":           {4, []logix.Member{atom("A", cip.TypeDINT, 0, 2)}, false},
		"far outside":       {4, []logix.Member{atom("A", cip.TypeDINT, 0, math.MaxInt32)}, false},
		"bit without host":  {8, []logix.Member{dint, atom("B", cip.TypeBOOL, 0, 4)}, false},
		"bit 8":             {8, []logix.Member{dint, host, atom("B", cip.TypeBOOL, 8, 4)}, false},
		"a bit twice":       {8, []logix.Member{dint, host, atom("B", cip.TypeBOOL, 1, 4), atom("C", cip.TypeBOOL, 1, 4)}, false},
		"a host over it":    {8, []logix.Member{dint, atom("ZZZZZZZZZZT0", cip.TypeSINT, 0, 3)}, false},
		"a host outside":    {4, []logix.Member{dint, host}, false},
		"a host that is no": {8, []logix.Member{dint, atom("ZZZZZZZZZZT0", cip.TypeDINT, 0, 4)}, false},
	} {
		st := &structure{size: int(tc.size)}
		for _, m := range tc.ms {
			if !m.Hidden() {
				fl := field{name: m.Name, node: node{name: m.Type.Atomic().String(), atom: m.Type.Atomic()}, off: int(m.Offset), bit: -1}
				if fl.node.atom == cip.TypeBOOL {
					fl.bit = int(m.Info)
				}
				st.fields = append(st.fields, fl)
			}
		}
		if got := layoutClear(&logix.Template{Size: tc.size, Members: tc.ms}, st); got != tc.clear {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// Every tag of three exports of Studio 5000, served by the simulated
// controller: each has its value, timers and nested structures included, and
// the same one when it is read member by member.
func TestExports(t *testing.T) {
	for name, want := range map[string]string{
		"gologix_program_v35.L5X": "Program:gologix_tests.TestTimer", "ra_logix_cicd_controller_v36.L5X": "", "otfabric_demo_controller.L5X": "Fans",
	} {
		t.Run(name, func(t *testing.T) {
			p := project(t, "../testdata/l5x/"+name)
			sim, err := logixsim.New(p)
			must(t, err)
			ctx, c := attach(t, sim.Attach, server.WithIdentity(sim.Identity()))
			lc, err := logix.New(c)
			must(t, err)
			listed, err := lc.Browse(ctx)
			must(t, err)
			var tags []string
			for _, b := range listed {
				if b.Kind != logix.KindProgram {
					tags = append(tags, b.Name)
				}
			}
			s, err := Take(ctx, c, Options{Tags: tags, Project: p})
			must(t, err)
			file(t, s)
			for i := range s.Tags {
				if g := &s.Tags[i]; g.State() != StateRead {
					t.Errorf("%s: %s, %+v", g.Name, g.State(), g.Value.Unreadable)
				}
			}
			if g, ok := s.Tag(want); want != "" && (!ok || g.Value.Parts == nil) {
				t.Errorf("no %s", want)
			}
			// One value of a structure at a time, by its own name.
			var names []string
			values := map[string]string{}
			types := s.typeMap()
			var walk func(name, typ string, dims []int, v *Value)
			walk = func(name, typ string, dims []int, v *Value) {
				ty := types[fold(typ)]
				switch {
				case len(names) == MaxTags || typ == "BOOL" && dims != nil:
				case dims != nil:
					for i := range v.Parts {
						walk(name+indexOf(i, dims), typ, nil, &v.Parts[i])
					}
				case ty != nil:
					for i := range ty.Members {
						m := &ty.Members[i]
						walk(name+"."+m.Name, m.Type, m.dims(), &v.Parts[i])
					}
				default:
					names, values[name] = append(names, name), v.Text
				}
			}
			for i := range s.Tags {
				walk(s.Tags[i].Name, s.Tags[i].Type, s.Tags[i].Dims, &s.Tags[i].Value)
			}
			single, err := Take(ctx, c, Options{Tags: names})
			must(t, err)
			for i := range single.Tags {
				if g := &single.Tags[i]; g.Value.Text != values[g.Name] || g.State() != StateRead {
					t.Errorf("%s: %+v by itself, %q in its tag", g.Name, g.Value, values[g.Name])
				}
			}
			t.Logf("%d tags, %d values", len(s.Tags), len(names))
		})
	}
}
