// SPDX-License-Identifier: MIT

package logix

import (
	"context"
	"errors"
	"strings"
	"testing"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
)

type oneInt struct{ A int32 }

// The low octet of a structure's type is the low octet of its template
// instance, and is not an atomic type: a structure whose instance ends in the
// code of BOOL or DWORD is a structure, as a tag, as a member, and in an array
// of either.
func TestBindStructureNamedLikeAnAtomicType(t *testing.T) {
	type outer struct {
		One  oneInt
		Many [3]oneInt
	}
	for _, id := range []uint16{0x200 | uint16(cip.TypeBOOL), 0x200 | uint16(cip.TypeDWORD), 0x200 | uint16(cip.TypeDINT)} {
		ts, c, _ := boundServer(t)
		must(t, ts.AddTemplate(Template{ID: id, Name: "In", Handle: 0x7001, Size: 4, Members: []Member{atom("A", cip.TypeDINT, 0, 0)}}))
		must(t, ts.AddTemplate(Template{ID: 0x400, Name: "Out", Handle: 0x7002, Size: 16, Members: []Member{nested("One", id, 0, 0), nested("Many", id, 3, 4)}}))
		must(t, ts.AddStructTag("S", id))
		must(t, ts.AddStructTag("Arr", id, 3))
		must(t, ts.AddStructTag("O", 0x400))
		roundTrip(t, c, "S", oneInt{7})
		roundTrip(t, c, "Arr", [3]oneInt{{1}, {2}, {3}})
		roundTrip(t, c, "Arr[2]", oneInt{9})
		roundTrip(t, c, "O", outer{One: oneInt{4}, Many: [3]oneInt{{5}, {6}, {7}}})
		roundTrip(t, c, "O.Many[1].A", int32(8))
		b := bound[outer](t, c, "O", ByMember())
		if v, err := b.Read(ctx); err != nil || v != (outer{One: oneInt{4}, Many: [3]oneInt{{5}, {8}, {7}}}) {
			t.Errorf("template 0x%03X by member: %+v, %v", id, v, err)
		}
	}
}

// A path that does not name one value is refused with a Go type that would
// fit what a wrong reading of it gives, so that only the path can be the
// reason; nothing is read.
func TestBindPathRefused(t *testing.T) {
	_, c, _ := boundServer(t)
	for _, tc := range []struct {
		tag  string
		err  error
		text string
	}{
		{"Flags[0]", bindTag[bool](c, "Flags[0]"), "index 0"},                        // one bit of a BOOL array
		{"Pump.Bits[0]", bindTag[bool](c, "Pump.Bits[0]"), "index 0"},                // the same of a member
		{"Fans.Speed", bindTag[float32](c, "Fans.Speed"), "not a member"},            // an array without an index
		{"Pump.Part.Travel", bindTag[int32](c, "Pump.Part.Travel"), "not a member"},  // the same of a member
		{"Count.Speed", bindTag[int32](c, "Count.Speed"), "not a member"},            // an atomic tag has none
		{"Totals[3]", bindTag[int32](c, "Totals[3]"), "index 3"},                     // one beyond the end
		{"Count[0]", bindTag[int32](c, "Count[0]"), "index 0"},                       // no array
		{"hidden", bindTag[int8](c, "struct1.ZZZZZZZZZZSTRUCT_A0"), "has no member"}, // the host of its bits
		{"hidden by member", bindTag[int8](c, "struct1.ZZZZZZZZZZSTRUCT_A0", ByMember()), "has no member"},
	} {
		if !errors.Is(tc.err, ethernetip.ErrInvalidOption) || !strings.Contains(tc.err.Error(), tc.text) {
			t.Errorf("%s: %v, want ErrInvalidOption with %q", tc.tag, tc.err, tc.text)
		}
	}
	must(t, bindTag[int32](c, "Totals[2]"))
}

func bindTag[T any](c *Client, tag string, opts ...BindOption) error {
	_, err := Bind[T](ctx, c, tag, opts...)
	return err
}

// A value is bound up to 16 MiB, which is what a read and a write take.
func TestBindSizeLimit(t *testing.T) {
	tm := Template{ID: 0x200, Name: "Big", Handle: 0x2222, Size: 1 << 20, Members: []Member{atom("A", cip.TypeDINT, 0, 0)}}
	arr := func(n uint32) *Client {
		c := templateClient(t, tm)
		tags := c.tagLists[""].tags
		tags[0].Type, tags[0].Dims[0] = NewStructType(tm.ID, 1), n
		return c
	}
	if err := bindErr[[16]oneInt](arr(16)); err != nil {
		t.Errorf("16 MiB: %v", err)
	}
	if err := bindErr[[17]oneInt](arr(17)); !errors.Is(err, ErrMismatch) || !strings.Contains(err.Error(), "17 elements of Big of 1048576 octets") {
		t.Errorf("17 MiB: %v", err)
	}
}

// A nested template that the controller does not give fails Bind, also where
// only Bind needs it: the kind of the tag was known without.
func TestBindNestedTemplateFails(t *testing.T) {
	c := templateClient(t, Template{ID: 0x200, Name: "__AOI", Handle: 0x2222, Size: 8, Members: []Member{nested("In", 0x201, 0, 0), atom("B", cip.TypeDINT, 0, 4)}})
	d := c.d.(*fakeDoer)
	d.resps = []cip.Response{{Status: cip.StatusResourceUnavailable}}
	_, err := Bind[struct {
		In oneInt
		B  int32
	}](ctx, c, "X", WithoutChangeCheck(), ByMember())
	if s, _ := ethernetip.StatusOf(err); s != cip.StatusResourceUnavailable || errors.Is(err, ErrMismatch) || len(d.reqs) != 1 {
		t.Errorf("%v after %d requests, want the controller's status", err, len(d.reqs))
	}
}

// The edges of what is taken for the hidden host of BOOL members: bit 7 is the
// last one, the last octet of the structure can be the host, and nothing but
// one SINT in the structure is one.
func TestBindHostEdges(t *testing.T) {
	type flag struct{ B bool }
	bit := atom("B", cip.TypeBOOL, 7, 3)
	host := atom("ZZZZZZZZZZh", cip.TypeSINT, 0, 3)
	tm := Template{ID: 0x200, Name: "T", Handle: 1, Size: 4, Members: []Member{host, bit}}
	if err := bindErr[flag](templateClient(t, tm)); err != nil {
		t.Errorf("bit 7 of the last octet: %v", err)
	}
	array := host
	array.Type = NewAtomicType(cip.TypeSINT, 1, 0)
	counted := host
	counted.Info = 2
	structure := host
	structure.Type = NewStructType(0x200|uint16(cip.TypeSINT), 0)
	beyond := host
	beyond.Offset = 4
	for name, h := range map[string]Member{"an array": array, "a count": counted, "a structure": structure, "beyond": beyond} {
		tm.Members = []Member{h, bit}
		c := templateClient(t, tm)
		c.templates[structure.Type.Template()] = &structB
		if err := bindErr[flag](c); !errors.Is(err, ErrMismatch) || !strings.Contains(err.Error(), "is not a SINT in it") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// An answer of another atomic type or length than the tag was bound with is
// not decoded: without the change check it is the only sign of a download.
func TestBindAtomicForeignAnswer(t *testing.T) {
	c := templateClient(t, structA)
	c.tagLists[""].tags[0].Type = NewAtomicType(cip.TypeDINT, 0, 0)
	b := bound[int32](t, c, "X", WithoutChangeCheck())
	d := c.d.(*fakeDoer)
	for name, r := range map[string]cip.Response{
		"REAL": ok(0xCA, 0, 0, 0, 0x80, 0x3F), "UDINT": ok(0xC8, 0, 1, 0, 0, 0), "INT": ok(0xC3, 0, 1, 0),
		"structure": ok(0xA0, 2, 1, 1, 1, 0, 0, 0),
	} {
		d.resps = []cip.Response{r}
		if v, err := b.Read(ctx); !errors.Is(err, ErrMismatch) || v != 0 {
			t.Errorf("%s: %v, %v", name, v, err)
		}
	}
	d.resps = []cip.Response{ok(0xC4, 0, 1, 0, 0, 0)}
	if v, err := b.Read(ctx); err != nil || v != 1 {
		t.Errorf("DINT: %v, %v", v, err)
	}
}

// A STRING whose LEN is beyond its octets is an error wherever it is read,
// and one that is too long to write sends nothing.
func TestBindStringOutOfRange(t *testing.T) {
	ts, c, _ := boundServer(t)
	must(t, ts.AddStructTag("Names", StringTemplate().ID, 2))
	names, mix := bound[[2]string](t, c, "Names"), bound[mixed](t, c, "Mix", ByMember())
	full := [2]string{1: strings.Repeat("y", StringCapacity)}
	must(t, names.Write(ctx, full))
	if v, err := names.Read(ctx); err != nil || v != full {
		t.Errorf("STRING of %d octets: %q, %v", StringCapacity, v, err)
	}
	writes := 0
	ts.OnWrite(func(string) { writes++ })
	long := strings.Repeat("x", StringCapacity+1)
	if err := names.Write(ctx, [2]string{"a", long}); !errors.Is(err, ErrType) || OutcomeOf(err) != OutcomeNotSent {
		t.Errorf("write of a long STRING: %v", err)
	}
	if rs, err := mix.WriteMembers(ctx, mixed{N: 1, Label: long}, "N", "Label"); !errors.Is(err, ErrType) || rs != nil {
		t.Errorf("members with a long STRING: %+v, %v", rs, err)
	}
	if writes != 0 {
		t.Errorf("%d writes", writes)
	}
	bad := make([]byte, 2*StringSize)
	bad[StringSize] = StringCapacity + 1
	must(t, ts.Set("Names", Value{Handle: StringHandle, Count: 2, Data: bad}))
	if v, err := names.Read(ctx); err == nil || v != [2]string{} {
		t.Errorf("array with a LEN of %d: %q, %v", StringCapacity+1, v, err)
	}
	whole := make([]byte, mixedT.Size)
	whole[12] = StringCapacity + 1
	must(t, ts.Set("Mix", Value{Handle: mixedT.Handle, Count: 1, Data: whole}))
	if v, err := mix.Read(ctx); err == nil || v != (mixed{}) {
		t.Errorf("member with a LEN of %d: %+v, %v", StringCapacity+1, v, err)
	}
}

// The name of an array of structures, with and without an index, stands for
// all members in it, and for no member whose name only begins like it.
func TestWriteMembersOfAnArray(t *testing.T) {
	ts, c, _ := boundServer(t)
	must(t, ts.AddTemplate(Template{ID: 0x401, Name: "Q", Handle: 0x7003, Size: 4, Members: []Member{atom("A", cip.TypeDINT, 0, 0)}}))
	must(t, ts.AddTemplate(Template{ID: 0x400, Name: "P", Handle: 0x7002, Size: 20, Members: []Member{
		nested("Part", 0x401, 3, 0), atom("PartNo", cip.TypeDINT, 0, 12), atom("Par", cip.TypeDINT, 0, 16)}}))
	must(t, ts.AddStructTag("P", 0x400))
	type parts struct {
		Part        [3]oneInt
		PartNo, Par int32
	}
	b := bound[parts](t, c, "P")
	v := parts{Part: [3]oneInt{{1}, {2}, {3}}, PartNo: 4, Par: 5}
	for _, tc := range []struct {
		name string
		want parts
		n    int
	}{
		{"Part", parts{Part: v.Part}, 3},
		{"part[1]", parts{Part: [3]oneInt{1: {2}}}, 1},
		{"Par", parts{Par: 5}, 1},
	} {
		must(t, b.Write(ctx, parts{}))
		rs, err := b.WriteMembers(ctx, v, tc.name)
		if err != nil || len(rs) != tc.n {
			t.Errorf("%s: %+v, %v", tc.name, rs, err)
		}
		if got, err := b.Read(ctx); err != nil || got != tc.want {
			t.Errorf("%s: %+v, %v, want %+v", tc.name, got, err, tc.want)
		}
	}
}

// Kind says of a tag of ListTags what Browse says of it.
func TestKindAgreesWithBrowse(t *testing.T) {
	_, c, _ := boundServer(t)
	tags, err := c.Browse(ctx)
	must(t, err)
	kinds := map[TagKind]bool{}
	for _, tg := range tags {
		k, err := c.Kind(ctx, tg.Tag)
		if err != nil || k != tg.Kind {
			t.Errorf("%s: %v, %v, Browse says %v", tg.Name, k, err, tg.Kind)
		}
		kinds[k] = true
	}
	if len(kinds) != 7 {
		t.Errorf("%d kinds seen, want all 7", len(kinds))
	}
}

// A change mark that the controller answers in part, or not at all, is no
// mark: a binding does not write on it, and the cause is told.
func TestBindWithoutAnAnswerOfTheChangeMark(t *testing.T) {
	for name, tc := range map[string]struct {
		resp cip.Response
		err  error
		want error
	}{
		"an attribute with an error": {resp: func() cip.Response {
			r := markReply(ChangeMark{1, 2, 3, 4, 5, false})
			r.Data[4] = byte(cip.StatusAttributeNotSupported)
			return r
		}(), want: ethernetip.ErrProtocol},
		"no answer": {err: ethernetip.ErrTimeout, want: ethernetip.ErrTimeout},
	} {
		c := templateClient(t, structA)
		b := bound[goA](t, c, "X", WithoutChangeCheck())
		b.opts.unchecked = false
		d := c.d.(*fakeDoer)
		value := ok(append([]byte{0xA0, 2, 0xC1, 0xFA}, make([]byte, 16)...)...)
		n := 0
		c.d = &funcDoer{func(req cip.Request) (cip.Response, error) {
			if req.Service == cip.ServiceReadTag {
				return value, nil
			}
			n++
			return tc.resp, tc.err
		}}
		if v, err := b.Read(ctx); !errors.Is(err, tc.want) || v != (goA{}) {
			t.Errorf("%s: read %+v, %v", name, v, err)
		}
		if err := b.Write(ctx, goA{Travel: 1}); !errors.Is(err, tc.want) || OutcomeOf(err) != OutcomeNotSent {
			t.Errorf("%s: write %v, %v", name, err, OutcomeOf(err))
		}
		if n != 2 || len(d.reqs) != 0 {
			t.Errorf("%s: %d requests besides the reads, want 2 for the mark", name, n)
		}
	}
}

type funcDoer struct {
	f func(cip.Request) (cip.Response, error)
}

func (d *funcDoer) Do(_ context.Context, req cip.Request) (cip.Response, error) { return d.f(req) }
