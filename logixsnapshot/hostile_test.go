// SPDX-License-Identifier: MIT

package logixsnapshot

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/client"
	"github.com/otfabric/go-ethernetip/internal/testenv"
	"github.com/otfabric/go-ethernetip/logix"
)

// listing answers every tag list with these tags, without external access.
func listing(c client.Doer, tags ...logix.Tag) doer {
	var b []byte
	for i, g := range tags {
		b = binary.LittleEndian.AppendUint32(b, uint32(i+1))
		b = binary.LittleEndian.AppendUint16(b, uint16(len(g.Name)))
		b = append(b, g.Name...)
		b = binary.LittleEndian.AppendUint16(b, uint16(g.Type))
		for _, d := range g.Dims {
			b = binary.LittleEndian.AppendUint32(b, d)
		}
		b = append(b, 0) // the external access
	}
	return doer{Doer: c, do: func(_ context.Context, req cip.Request) (r cip.Response, err error, done bool) {
		return cip.Response{Data: b}, nil, req.Service == cip.ServiceGetInstanceAttributeList
	}}
}

// states are the tags with their types and what became of them.
func states(s *Snapshot) string {
	var out []string
	for i := range s.Tags {
		g := &s.Tags[i]
		out = append(out, strings.TrimSpace(fmt.Sprintf("%.20s %s %s", g.Name, g.typeText(), g.State())))
		if g.Value.Unreadable != nil {
			out[i] = fmt.Sprintf("%.20s %s", g.Name, g.Value.summary())
		}
	}
	return strings.Join(out, ", ")
}

func wantStates(t *testing.T, s *Snapshot, err error, want string) {
	t.Helper()
	must(t, err)
	file(t, s)
	if got := states(s); got != want {
		t.Errorf("%s\nwant %s", got, want)
	}
}

// Dimensions whose product does not fit in 32 bits, and definitions that
// contradict themselves, are of one tag: the others are read. This is run with
// GOARCH=386 as well.
func TestHostileListing(t *testing.T) {
	ts := logix.NewTagServer()
	must(t, ts.AddTag("D", cip.TypeDINT))
	ctx, c := attach(t, ts.Attach)
	d := logix.Tag{Name: "D", Type: logix.NewAtomicType(cip.TypeDINT, 0, 0)}
	grid := func(dims ...uint32) logix.Tag {
		g := logix.Tag{Name: "G", Type: logix.NewAtomicType(cip.TypeDINT, len(dims), 0)}
		copy(g.Dims[:], dims)
		return g
	}
	for name, tc := range map[string]struct {
		tags []logix.Tag
		want string
	}{
		"first dimension 0": {[]logix.Tag{d, grid(0, 5)}, "D DINT read, G size"},
		"last dimension 0":  {[]logix.Tag{d, grid(5, 0)}, "D DINT read, G size"},
		"large dimension":   {[]logix.Tag{d, grid(2, 9000000)}, "D DINT read, G size"},
		"listed twice":      {[]logix.Tag{d, grid(2), grid(2)}, "D DINT read, G type"},
		"no ASCII":          {[]logix.Tag{d, {Name: "\u212a", Type: d.Type}}, "D DINT read, G not-listed"},
	} {
		t.Run(name, func(t *testing.T) {
			s, err := Take(ctx, listing(c, tc.tags...), Options{Tags: []string{"D", "G"}})
			wantStates(t, s, err, tc.want)
		})
	}
	if s, err := Take(ctx, listing(c, d, grid(65536, 65536)), Options{Tags: []string{"G"}}); !errors.Is(err, ErrLimit) || s != nil {
		t.Errorf("2^32 elements: %v", err)
	}
	// U+212A is a K in lower case for Unicode, and not for a controller.
	s, err := Take(ctx, listing(c, logix.Tag{Name: "\u212a", Type: d.Type}), Options{Tags: []string{"K"}})
	wantStates(t, s, err, "K not-listed")
}

// A structure of 2^24 octets, 256 times, and an answer without octets: the
// product is 0 in 32 bits.
func TestHostileSize(t *testing.T) {
	ts := logix.NewTagServer()
	must(t, ts.AddTemplate(logix.Template{ID: 0x300, Name: "Big", Handle: 1, Size: 1 << 24, Members: []logix.Member{atom("A", cip.TypeDINT, 0, 0)}}))
	must(t, ts.AddStructTag("S", 0x300))
	ctx, c := attach(t, ts.Attach)
	d := listing(c, logix.Tag{Name: "S", Type: logix.NewStructType(0x300, 1), Dims: [3]uint32{256}})
	d.packet = &ethernetip.CIPError{Status: cip.StatusServiceNotSupported}
	list := d.do
	d.do = func(ctx context.Context, req cip.Request) (cip.Response, error, bool) {
		if _, tag := req.Path[0].(cip.SymbolSegment); tag && req.Service == cip.ServiceReadTag {
			return cip.Response{Data: []byte{0xA0, 0x02, 0x01, 0x00}}, nil, true
		}
		return list(ctx, req)
	}
	s, err := Take(ctx, d, Options{Tags: []string{"S"}})
	wantStates(t, s, err, "S mismatch")
}

func TestLargeProducts(t *testing.T) {
	for _, dims := range [][]int{{65536, 65536}, {1 << 30, 4}, {2147483647, 2147483647, 2147483647}, {MaxValues, 2}} {
		if n := elements(dims); n != MaxValues+1 {
			t.Errorf("%v: %d elements", dims, n)
		}
		text := strings.ReplaceAll(fmt.Sprint(dims), " ", ", ")
		for _, value := range []string{"5", "[5]", "[]"} {
			if _, err := Parse(strings.NewReader(minimal("", minimalTag("T", `"type": "DINT", "dims": `+text+`, `, value)))); !errors.Is(err, ErrFormat) {
				t.Errorf("%s for %v: %v", value, dims, err)
			}
		}
	}
	st := &structure{fields: []field{{n: MaxValues}, {n: MaxValues, node: node{st: &structure{values: MaxValues}}}}}
	r := request{node: node{st: st}, dims: []int{65535}}
	if n := r.values(); n <= MaxValues || n > 2*MaxValues {
		t.Errorf("%d values", n)
	}
	if f := (field{n: 1 << 16, node: node{st: &structure{size: 1 << 24}}}); f.octets() != 1<<40 {
		t.Errorf("%d octets", f.octets())
	}
}

// How deep a structure is does not depend on the tag through which it was
// found first, nor does which of two structures with one name is taken.
func TestOrderOfTheTags(t *testing.T) {
	ts := logix.NewTagServer()
	for i := range 40 {
		m := atom("A", cip.TypeDINT, 0, 0)
		if i > 0 {
			m = nested("M", uint16(0x200+i-1), 0, 0)
		}
		must(t, ts.AddTemplate(logix.Template{ID: uint16(0x200 + i), Name: fmt.Sprintf("C%02d", i), Handle: uint16(0x1000 + i), Size: 4, Members: []logix.Member{m}}))
		must(t, ts.AddStructTag(fmt.Sprintf("T%02d", i), uint16(0x200+i)))
	}
	must(t, ts.AddTemplate(logix.Template{ID: 0x300, Name: "Fine", Handle: 1, Size: 4, Members: []logix.Member{atom("A", cip.TypeDINT, 0, 0)}}))
	must(t, ts.AddTemplate(logix.Template{ID: 0x301, Name: "fine", Handle: 2, Size: 8, Members: []logix.Member{atom("B", cip.TypeLINT, 0, 0)}}))
	must(t, ts.AddStructTag("X", 0x300))
	must(t, ts.AddStructTag("Y", 0x301))
	ctx, c := attach(t, ts.Attach)
	names := []string{"T39", "T05", "T31", "T32", "Y", "X", "T07"}
	const want = "T05 C05 read, T07 C07 read, T31 C31 read, T32 type, T39 type, X Fine read, Y type"
	for range 2 {
		s, err := Take(ctx, c, Options{Tags: names})
		wantStates(t, s, err, want)
		slices.Reverse(names)
	}
	s, err := Take(ctx, c, Options{Tags: []string{"T07", "T05", "T39"}})
	wantStates(t, s, err, "T05 C05 read, T07 C07 read, T39 type")
}

// Names of members that no request can have, and one that is legal in each part
// and too long as a whole.
func TestLongNames(t *testing.T) {
	const deep = 13
	ts := logix.NewTagServer()
	must(t, ts.AddTag("D", cip.TypeDINT))
	must(t, ts.AddTemplate(logix.Template{ID: 0x300, Name: "AB:Mod:0", Handle: 1, Size: 8, Members: []logix.Member{atom(strings.Repeat("N", 41), cip.TypeDINT, 0, 0), atom("B", cip.TypeDINT, 0, 4)}}))
	must(t, ts.AddStructTag("L", 0x300))
	for i := range deep {
		ms := []logix.Member{atom("A", cip.TypeDINT, 0, 0), nested("S", logix.StringTemplate.ID, 0, 4)}
		if i > 0 {
			ms = []logix.Member{nested(strings.Repeat("M", 40), uint16(0x200+i-1), 0, 0)}
		}
		must(t, ts.AddTemplate(logix.Template{ID: uint16(0x200 + i), Name: fmt.Sprintf("C%02d", i), Handle: uint16(0x1000 + i), Size: 92, Members: ms}))
		must(t, ts.AddStructTag(fmt.Sprintf("Deep%02d", i), uint16(0x200+i)))
	}
	ctx, c := attach(t, ts.Attach)
	s, err := Take(ctx, c, Options{Tags: []string{"D", "L", "Deep10", "Deep12"}})
	wantStates(t, s, err, "D DINT read, Deep10 C10 read, Deep12 C12 unreadable, L type")
	v := &s.Tags[2].Value
	for v.Unreadable == nil {
		v = &v.Parts[0]
	}
	if v.Unreadable.Code != CodeSize {
		t.Errorf("%+v", v.Unreadable)
	}
	// What is named is checked before anything is asked.
	for _, n := range []string{"Program:Sch\u00f6n.X", "T" + strings.Repeat(".Member", 200)} {
		if _, err := Take(ctx, doer{}, Options{Tags: []string{n}}); !errors.Is(err, ethernetip.ErrInvalidOption) {
			t.Errorf("%.40q: %v", n, err)
		}
	}
	s, err = Take(ctx, c, Options{Tags: []string{"Nope[\t1, 02].A", "nope[1,3]"}})
	wantStates(t, s, err, "Nope[1,2].A not-listed, nope[1,3] not-listed")
	if _, err := Take(ctx, doer{}, Options{Tags: []string{"D[01]", "d[ 1]"}}); !errors.Is(err, ethernetip.ErrInvalidOption) {
		t.Errorf("named twice: %v", err)
	}
}

// A template that cannot be decoded is of the tags that have it.
func TestMalformedTemplate(t *testing.T) {
	f := serve(t)
	d := doer{Doer: f.c, do: func(_ context.Context, req cip.Request) (r cip.Response, err error, done bool) {
		return cip.Response{Data: []byte{1, 2, 3}}, nil, req.Service == cip.ServiceReadTemplate
	}}
	s, err := Take(f.ctx, d, Options{Tags: []string{"Grid", "Shape1"}})
	wantStates(t, s, err, "Grid INT[2,3] read, Shape1 type")
}

// A doer that sends one request at a time is enough.
func TestSingleRequests(t *testing.T) {
	f := serve(t)
	f.fill(t)
	tags := []string{"Grid", "Shape1", "Named1", "Text"}
	s, err := Take(f.ctx, struct{ client.Doer }{f.c}, Options{Tags: tags})
	must(t, err)
	if r := Compare(s, f.take(t, tags...)); r.Outcome != OutcomeEqual {
		t.Errorf("%+v", r)
	}
}

// A controller that begins to tell of changes may have ended a download
// meanwhile. One that is locked tells nothing of them.
func TestMarkComesOrIsLocked(t *testing.T) {
	f := serve(t)
	n := 0
	mark := func(st cip.GeneralStatus, only int) doer {
		return doer{Doer: f.c, do: func(_ context.Context, req cip.Request) (r cip.Response, err error, done bool) {
			if !to(req, 0xAC) {
				return r, nil, false
			}
			if n++; only != 0 && n != only {
				return r, nil, false
			}
			r, err = refuse(st)
			return r, err, true
		}}
	}
	if s, err := Take(f.ctx, mark(cip.StatusPathDestinationUnknown, 1), Options{Tags: []string{"Grid"}}); !errors.Is(err, logix.ErrChanged) || s != nil {
		t.Errorf("told only at the end: %v", err)
	}
	s, err := Take(f.ctx, mark(cip.StatusDeviceStateConflict, 0), Options{Tags: []string{"Grid"}})
	must(t, err)
	if s.ChangesTold {
		t.Error("a locked controller told that nothing changed")
	}
	n = 0
	if _, err := Take(f.ctx, mark(cip.StatusDeviceStateConflict, 1), Options{Tags: []string{"Grid"}}); !errors.Is(err, logix.ErrChanged) {
		t.Errorf("unlocked meanwhile: %v", err)
	}
}

// The name of a value is put together only for one that is reported: a long one
// above many values costs neither the parser nor the comparison.
func TestLongNameAboveManyValues(t *testing.T) {
	const n = 20000
	member := strings.Repeat("L", maxMember)
	text := func(name, value string) string {
		return minimal(`{"name":"I","members":[{"name":"M","type":"SINT"}]},{"name":"O","members":[{"name":"`+member+`","type":"I","elements":`+strconv.Itoa(n)+`}]}`,
			minimalTag(name, `"type": "O", `, `{"`+member+`":[`+repeat(n, func(int) string { return `{"M":` + value + `}` })+`]}`))
	}
	long := "T" + strings.Repeat(".A", (maxName-1)/2)
	one, err := Parse(strings.NewReader(text(long, "0")))
	must(t, err)
	short, err := Parse(strings.NewReader(text("T", "0")))
	must(t, err)
	measure := func(s *Snapshot) uint64 {
		return testenv.PerCall(t, 2, func() {
			if r := Compare(s, s); r.Outcome != OutcomeEqual {
				t.Error(r.Outcome)
			}
		}).Octets
	}
	if a, b := measure(short), measure(one); b > a+1<<20 {
		t.Errorf("%d octets, %d with a long name", a, b)
	}
	for what, file := range map[string]string{
		"tag":    text(long+"xx", "0"),
		"member": minimal(`{"name":"O","members":[{"name":"`+member+`L","type":"SINT"}]}`, minimalTag("T", `"type": "O", `, `{"`+member+`L":0}`)),
		"type":   minimal(`{"name":"`+strings.Repeat("Y", maxName+1)+`","members":[]}`, minimalTag("T", `"type": "DINT", `, "0")),
	} {
		if _, err := Parse(strings.NewReader(file)); !errors.Is(err, ErrFormat) {
			t.Errorf("a %s with a long name: %v", what, err)
		}
	}
}

// What the controller said of the two decides whether a tag, or a member of
// one, is missing.
func TestCompareEvidence(t *testing.T) {
	not := func(name string, u *Unreadable) Tag { return Tag{Name: name, Value: Value{Unreadable: u}} }
	refused := &Unreadable{Code: CodeRefused, Status: 0x0F}
	seen := not("T", refused)
	seen.Access = logix.AccessReadOnly
	for name, tc := range map[string]struct {
		a, b    Tag
		outcome Outcome
		schema  Schema
	}{
		"list refused before": {not("T", refused), not("T", unreadable(CodeNotListed)), OutcomeIndeterminate, SchemaIndeterminate},
		"list refused after":  {not("T", unreadable(CodeNotListed)), not("T", refused), OutcomeIndeterminate, SchemaIndeterminate},
		"listed, refused":     {seen, not("T", unreadable(CodeNotListed)), OutcomeMissing, SchemaIncompatible},
		"no form":             {not("T", unreadable(CodeType)), not("T", unreadable(CodeNotListed)), OutcomeMissing, SchemaIncompatible},
		"member gone":         {tag("T.B", "DINT", v("1")), not("T.B", unreadable(CodeNoMember)), OutcomeIncompatible, SchemaIncompatible},
		"member new":          {not("T.B", unreadable(CodeNoMember)), tag("T.B", "DINT", v("1")), OutcomeIncompatible, SchemaIncompatible},
		"member in neither":   {not("T.B", unreadable(CodeNoMember)), not("T.B", unreadable(CodeNoMember)), OutcomeUnreadable, SchemaIndeterminate},
	} {
		r := Compare(snap(nil, tc.a), snap(nil, tc.b))
		if g := r.Tags[0]; g.Outcome != tc.outcome || g.Schema != tc.schema || len(g.Differences) == 0 {
			t.Errorf("%s: %+v", name, g)
		}
	}
	// A structure that differs is reported beside dimensions that do.
	motor := func(m ...Member) []Type { return []Type{{Name: "Motor", Members: m}} }
	a, b := Member{Name: "A", Type: "DINT"}, Member{Name: "B", Type: "DINT"}
	r := Compare(snap(motor(a, b), tag("Ms", "Motor", v(v("1", "2"), v("3", "4")), 2)), snap(motor(a), tag("Ms", "Motor", v(v("1")), 1)))
	if len(r.Types) != 1 || r.Types[0].Name != "Motor" || r.Tags[0].Outcome != OutcomeIncompatible {
		t.Errorf("%+v", r)
	}
}

// The name of an element is the same whether the tag is there or not.
func TestDeletedElement(t *testing.T) {
	f := serve(t)
	before := f.take(t, "Grid[1, 02]")
	after, err := Take(f.ctx, listing(f.c, logix.Tag{Name: "Other", Type: logix.NewAtomicType(cip.TypeDINT, 0, 0)}), Options{Tags: []string{"Grid[1, 02]"}})
	must(t, err)
	if r := Compare(before, after); r.Outcome != OutcomeDifferent || len(r.Tags) != 1 || r.Tags[0].Name != "Grid[1,2]" || r.Tags[0].Outcome != OutcomeMissing {
		t.Errorf("%+v", r)
	}
}
