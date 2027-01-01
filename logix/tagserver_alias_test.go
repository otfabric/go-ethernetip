// SPDX-License-Identifier: MIT

package logix

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
)

func ints(t testing.TB, typ cip.DataType, v ...int64) Value {
	t.Helper()
	x, err := Ints(typ, v...)
	must(t, err)
	return x
}

func words(v ...uint16) []byte {
	var b []byte
	for _, x := range v {
		b = cip.AppendUint16(b, x)
	}
	return b
}

func wantOK(t *testing.T, what string, r cip.Response) cip.Response {
	t.Helper()
	wantStatus(t, what, r, cip.StatusSuccess)
	return r
}

// list returns the tag list as a client reads it.
func (h *harness) list(program string) map[string]Tag {
	h.t.Helper()
	path := cip.Path{cip.ClassSegment(cip.ClassSymbol), cip.InstanceSegment(0)}
	if program != "" {
		path = append(cip.Path{cip.SymbolSegment{Name: program}}, path...)
	}
	r := wantOK(h.t, "list", h.do(cip.Request{Service: cip.ServiceGetInstanceAttributeList, Path: path, Data: words(5, 1, 2, 7, 8, 10)}, true))
	out := map[string]Tag{}
	rd := cip.NewReader(r.Data)
	for rd.Len() > 0 {
		inst, name := rd.Uint32(), rd.String()
		tag := Tag{Name: name, Instance: inst, Type: SymbolType(rd.Uint16())}
		size := rd.Uint16()
		for i := range tag.Dims {
			tag.Dims[i] = rd.Uint32()
		}
		tag.Access = externalAccess(rd.Uint8())
		if rd.Err() != nil {
			h.t.Fatal(rd.Err())
		}
		out[name] = tag
		h.sizes[name] = int(size)
	}
	return out
}

// An alias is another name for the storage of its target.
func TestTagServerAlias(t *testing.T) {
	h := newHarness(t)
	for _, a := range [][2]string{
		{"Whole", "Big"}, {"Element", "Big[7]"}, {"Cell", "Grid[1,2]"}, {"Words", "Bits"}, {"Word", "Bits[1]"}, {"Bit33", "Bits[1].1"},
		{"CountBit", "Count.31"}, {"Struct", "Outs[1]"}, {"Structs", "Outs"}, {"Member", "Outs[1].In.A"}, {"MemberBit", "Outs[1].In.B"},
		{"Inners", "Outs[0].Ins"}, {"MemberBits", "Outs[1].Flags"}, {"Chars", "Outs[0].Txt.DATA"}, {"Second", "Struct"}, {"Third", "Second.In.A"},
		{"Local2", "Program:Main.Local"}, {"Program:Main.Count", "Count"}, {"Program:Other.Bit", "Program:Main.Count.3"},
	} {
		if err := h.ts.AddAlias(a[0], a[1]); err != nil {
			t.Fatal(err)
		}
	}
	same := func(alias, target string, v Value) {
		t.Helper()
		wantOK(t, alias, h.write(alias, v))
		a, b := wantOK(t, alias, h.read(alias, v.Count)), wantOK(t, target, h.read(target, v.Count))
		if !bytes.Equal(a.Data, b.Data) || !bytes.HasSuffix(a.Data, v.Data) {
			t.Errorf("%s: % X, %s: % X, written % X", alias, a.Data, target, b.Data, v.Data)
		}
	}
	same("Whole", "Big", ints(t, cip.TypeINT, 1, 2, 3))
	same("Whole[5]", "Big[5]", ints(t, cip.TypeINT, 4, 5))
	same("Element", "Big[7]", ints(t, cip.TypeINT, -7))
	same("Words[1]", "Bits[1]", ints(t, cip.TypeDWORD, 0x55))
	same("Word", "Bits[1]", ints(t, cip.TypeDWORD, 0xAA))
	same("Struct.In.A", "Outs[1].In.A", ints(t, cip.TypeINT, 21))
	same("Structs[1].X", "Outs[1].X", ints(t, cip.TypeDINT, 22))
	same("Member", "Outs[1].In.A", ints(t, cip.TypeINT, 23))
	same("Third", "Struct.In.A", ints(t, cip.TypeINT, 24))
	same("MemberBit", "Outs[1].In.B", Value{Type: cip.TypeBOOL, Count: 1, Data: []byte{1}})
	same("Inners[1].A", "Outs[0].Ins[1].A", ints(t, cip.TypeINT, 25))
	same("MemberBits[1]", "Outs[1].Flags[1]", ints(t, cip.TypeDWORD, 0x80))
	same("Chars[2]", "Outs[0].Txt.DATA[2]", ints(t, cip.TypeSINT, 'x', 'y'))
	same("Local2", "Program:Main.Local", ints(t, cip.TypeSINT, 9))
	real, _ := Floats(cip.TypeREAL, 1.5)
	same("Cell", "Grid[1,2]", real)

	// A bit of an integer is a BOOL of its own under the alias, and leaves
	// the other bits alone.
	must(t, h.ts.Set("Count", ints(t, cip.TypeDINT, 1)))
	wantOK(t, "bit", h.write("CountBit", ints(t, cip.TypeBOOL, 1)))
	wantOK(t, "bit of an alias", h.write("Program:Other.Bit", ints(t, cip.TypeBOOL, 1)))
	if v, _ := h.ts.Get("Count"); !bytes.Equal(v.Data, []byte{9, 0, 0, 0x80}) {
		t.Errorf("Count % X", v.Data)
	}
	wantOK(t, "bit", h.write("CountBit", ints(t, cip.TypeBOOL, 0)))
	if v, _ := h.ts.Get("Count"); !bytes.Equal(v.Data, []byte{9, 0, 0, 0}) {
		t.Errorf("Count % X", v.Data)
	}
	// BOOL 33 of the array, kept as 0xAA in the second DWORD.
	if v, err := h.ts.Get("Bit33"); err != nil || v.Type != cip.TypeBOOL || !bytes.Equal(v.Data, []byte{1}) {
		t.Errorf("Bit33 %v %v", v, err)
	}
	// An alias of one element ends there; nothing is below a bit.
	wantBeyond(t, "past the element", h.read("Element", 2))
	wantStatus(t, "index of an element", h.read("Element[1]", 1), cip.StatusPathSegmentError)
	wantStatus(t, "below a bit", h.read("CountBit.X", 1), cip.StatusPathSegmentError)
	wantBeyond(t, "beyond the array", h.read("Whole[1000]", 1))
	rmw := cat(le16(1), []byte{1, 0xFF})
	wantStatus(t, "modify a bit", h.do(cip.Request{Service: cip.ServiceReadModifyWriteTag, Path: h.path("CountBit"), Data: rmw}, false), cip.StatusGeneralError, ExtTypeMismatch)

	// The controller's own access works by either name.
	must(t, h.ts.Set("Element", ints(t, cip.TypeINT, 77)))
	must(t, h.ts.Set("CountBit", ints(t, cip.TypeBOOL, 1)))
	if v, _ := h.ts.Get("Big"); v.Data[14] != 77 {
		t.Errorf("Big[7] % X", v.Data[14:16])
	}
	if v, err := h.ts.Get("Inners"); err != nil || v.Handle != 0x1111 || v.Count != 2 || len(v.Data) != 8 {
		t.Errorf("Inners %v %v", v, err)
	}
	// Set stores the octet of a BOOL tag as given, a client's write 0 or 1.
	must(t, h.ts.Set("Flag", ints(t, cip.TypeBOOL, 1)))
	if v, _ := h.ts.Get("Flag"); !bytes.Equal(v.Data, []byte{0xFF}) {
		t.Errorf("Flag % X", v.Data)
	}
	wantOK(t, "BOOL", h.write("Flag", ints(t, cip.TypeBOOL, 1)))
	if v, _ := h.ts.Get("Flag"); !bytes.Equal(v.Data, []byte{1}) {
		t.Errorf("Flag % X", v.Data)
	}
	if err := h.ts.Set("Element", ints(t, cip.TypeINT, 1, 2)); !errors.Is(err, ErrType) {
		t.Errorf("two values in one element: %v", err)
	}

	// By instance, and in the tag list with the type of the target.
	l := h.list("")
	for name, want := range map[string]struct {
		typ  SymbolType
		dim  uint32
		size int
	}{
		"Whole": {NewAtomicType(cip.TypeINT, 1, 0), 1000, 2}, "Element": {NewAtomicType(cip.TypeINT, 0, 0), 0, 2}, "Cell": {NewAtomicType(cip.TypeREAL, 0, 0), 0, 4},
		"Words": {NewAtomicType(cip.TypeDWORD, 1, 0), 64, 4}, "Word": {NewAtomicType(cip.TypeDWORD, 0, 0), 0, 4}, "Bit33": {NewAtomicType(cip.TypeBOOL, 0, 0), 0, 1},
		"Struct": {NewStructType(0x20, 0), 0, 116}, "Structs": {NewStructType(0x20, 1), 2, 116}, "MemberBit": {NewAtomicType(cip.TypeBOOL, 0, 0), 0, 1},
		"MemberBits": {NewAtomicType(cip.TypeDWORD, 1, 0), 40, 4}, "Inners": {NewStructType(0x10, 1), 2, 4}, "Text": {NewStructType(StringTemplate().ID, 0), 0, 88},
		"Program:Main": {0x1068, 0, 0},
	} {
		got := l[name]
		if got.Type != want.typ || got.Dims[0] != want.dim || h.sizes[name] != want.size || got.Access != AccessReadWrite {
			t.Errorf("%s is listed as %+v with %d octets, want %+v", name, got, h.sizes[name], want)
		}
	}
	r := wantOK(t, "by instance", h.do(cip.Request{Service: cip.ServiceReadTag, Path: cip.ObjectPath(cip.ClassSymbol, l["Element"].Instance), Data: le16(1)}, true))
	if !bytes.Equal(r.Data, []byte{0xC3, 0, 77, 0}) {
		t.Errorf("by instance % X", r.Data)
	}
	if _, ok := h.list("Program:Main")["Count"]; !ok {
		t.Error("the alias in the program is not in its list")
	}
}

func TestTagServerAliasRefused(t *testing.T) {
	h := newHarness(t)
	must(t, h.ts.AddAlias("Bit", "Count.1"))
	for _, a := range [][2]string{
		{"A", ""}, {"A", "Nope"}, {"A", "A"}, {"A", "Big[1000]"}, {"A", "Grid[1]"}, {"A", "Count.32"}, {"A", "Speed.1"}, {"A", "Outs[0].Nope"}, {"A", "Outs.X"},
		{"A", "Outs[0].1"}, {"A", "Big.1"}, {"A", "Bit.0"}, {"A", "Outs[0].ZZZ"}, {"Count", "Speed"}, {"1A", "Count"}, {"Program:Main.a:b", "Count"}, {"A", "Program:Nope.X"},
	} {
		if err := h.ts.AddAlias(a[0], a[1]); !errors.Is(err, ethernetip.ErrInvalidOption) {
			t.Errorf("alias %q of %q: %v", a[0], a[1], err)
		}
	}
	last := "Count"
	for i := range maxAliases {
		name := fmt.Sprintf("Chain%d", i)
		must(t, h.ts.AddAlias(name, last))
		last = name
	}
	wantOK(t, "chain", h.write(last, ints(t, cip.TypeDINT, 5)))
	if err := h.ts.AddAlias("TooFar", last); !errors.Is(err, ethernetip.ErrInvalidOption) {
		t.Errorf("one alias too many: %v", err)
	}
}

// An alias never gives more access than what it stands for, and may give less.
func TestTagServerAliasAccess(t *testing.T) {
	rw, ro, none := AccessReadWrite, AccessReadOnly, AccessNone
	v := ints(t, cip.TypeINT, 3)
	for _, c := range []struct {
		tag, member, alias ExternalAccess
		constant           string
		read, write        cip.GeneralStatus
		listed             ExternalAccess
	}{
		{rw, rw, rw, "", 0, 0, rw},
		{ro, rw, rw, "", 0, cip.StatusPrivilegeViolation, ro},
		{rw, ro, rw, "", 0, cip.StatusPrivilegeViolation, ro},
		{rw, rw, ro, "", 0, cip.StatusPrivilegeViolation, ro},
		{none, rw, rw, "", cip.StatusPathDestinationUnknown, cip.StatusPathDestinationUnknown, none},
		{rw, none, rw, "", cip.StatusPrivilegeViolation, cip.StatusPrivilegeViolation, none},
		{ro, rw, none, "", cip.StatusPathDestinationUnknown, cip.StatusPathDestinationUnknown, none},
		{rw, rw, rw, "Outs", 0, cip.StatusPrivilegeViolation, rw},
		{rw, rw, rw, "Alias", 0, cip.StatusPrivilegeViolation, rw},
	} {
		h := newHarness(t)
		must(t, h.ts.AddAlias("Alias", "Outs[1].In.A"))
		must(t, h.ts.AddAlias("Again", "Alias"))
		must(t, h.ts.SetAccess("Outs", c.tag))
		must(t, h.ts.SetMemberAccess(0x10, "a", c.member))
		must(t, h.ts.SetAccess("Alias", c.alias))
		if c.constant != "" {
			must(t, h.ts.SetConstant(c.constant, true))
		}
		for _, name := range []string{"Alias", "Again"} {
			what := fmt.Sprintf("%s: %+v", name, c)
			wantStatus(t, what, h.read(name, 1), c.read)
			wantStatus(t, what, h.write(name, v), c.write)
			got, ok := h.list("")[name]
			if ok != (c.listed != none) || ok && got.Access != c.listed {
				t.Errorf("%s: listed %v with %v", what, ok, got.Access)
			}
		}
		// The target keeps what it has of its own.
		if c.alias != rw || c.constant == "Alias" {
			want := cip.StatusSuccess
			if c.tag == ro {
				want = cip.StatusPrivilegeViolation
			}
			wantStatus(t, "target", h.write("Outs[1].In.A", v), want)
		}
		// The controller itself is not bound by it.
		must(t, h.ts.Set("Again", v))
	}
}

// 1756-PM020H, page 33: a member of less access restricts the structure as a
// whole, at every level, and leaves the other members alone.
func TestTagServerMemberAccess(t *testing.T) {
	h := newHarness(t)
	inner, outer := wantOK(t, "read", h.read("Outs[0].In", 1)), wantOK(t, "read", h.read("Outs", 2))
	value := func(r cip.Response, count int) Value {
		return Value{Handle: uint16(r.Data[2]) | uint16(r.Data[3])<<8, Count: count, Data: r.Data[4:]}
	}
	status := func(what string, read, write cip.GeneralStatus) {
		t.Helper()
		wantStatus(t, what+": read inner", h.read("Outs[0].In", 1), read)
		wantStatus(t, what+": read outer", h.read("Outs", 2), read)
		wantStatus(t, what+": write inner", h.write("Outs[0].In", value(inner, 1)), write)
		wantStatus(t, what+": write outer", h.write("Outs", value(outer, 2)), write)
		wantOK(t, what+": another member", h.write("Outs[0].In.B", ints(t, cip.TypeBOOL, 1)))
		wantOK(t, what+": another structure", h.write("Text", Value{Handle: StringTemplate().Handle, Count: 1, Data: make([]byte, 88)}))
	}
	status("all", 0, 0)
	must(t, h.ts.SetMemberAccess(0x10, "A", AccessReadOnly))
	status("read only", 0, cip.StatusPrivilegeViolation)
	wantOK(t, "the member", h.read("Outs[0].In.A", 1))
	wantStatus(t, "the member", h.write("Outs[0].In.A", ints(t, cip.TypeINT, 1)), cip.StatusPrivilegeViolation)
	rmw := cip.Request{Service: cip.ServiceReadModifyWriteTag, Path: h.path("Outs[0].In.A"), Data: cat(le16(2), []byte{1, 0, 0xFF, 0xFF})}
	wantStatus(t, "modify the member", h.do(rmw, false), cip.StatusPrivilegeViolation)
	must(t, h.ts.SetMemberAccess(0x10, "A", AccessNone))
	status("none", cip.StatusPrivilegeViolation, cip.StatusPrivilegeViolation)
	wantStatus(t, "the member", h.read("Outs[0].In.A", 1), cip.StatusPrivilegeViolation)
	must(t, h.ts.SetMemberAccess(0x10, "A", AccessReadWrite))
	status("all again", 0, 0)
	// A member that is a structure restricts what is in it.
	must(t, h.ts.SetMemberAccess(0x20, "Ins", AccessReadOnly))
	wantOK(t, "below", h.read("Outs[0].Ins[1].A", 1))
	wantStatus(t, "below", h.write("Outs[0].Ins[1].A", ints(t, cip.TypeINT, 1)), cip.StatusPrivilegeViolation)
	wantOK(t, "the same type elsewhere", h.write("Outs[0].In.A", ints(t, cip.TypeINT, 1)))

	for _, err := range []error{
		h.ts.SetMemberAccess(0x99, "A", AccessReadOnly), h.ts.SetMemberAccess(0x10, "Nope", AccessReadOnly), h.ts.SetMemberAccess(0x10, "A", AccessUnknown),
		h.ts.SetConstant("Nope", true),
		h.ts.SetAllMemberAccess(0x10, map[string]ExternalAccess{"A": AccessNone, "Nope": AccessNone}),
		h.ts.SetAllMemberAccess(0x10, map[string]ExternalAccess{"A": AccessNone, "a": AccessReadOnly}),
	} {
		if !errors.Is(err, ethernetip.ErrInvalidOption) {
			t.Errorf("%v", err)
		}
	}
	// Nothing of a refused call is left.
	wantOK(t, "after an error", h.read("Outs[0].In.A", 1))
	// A template that comes later inherits what is in it.
	must(t, h.ts.SetMemberAccess(0x10, "A", AccessReadOnly))
	must(t, h.ts.AddTemplate(Template{ID: 0x30, Name: "Late", Handle: 0x3333, Size: 4, Members: []Member{{Name: "In", Type: NewStructType(0x10, 0)}}}))
	must(t, h.ts.AddStructTag("Late", 0x30))
	wantStatus(t, "late", h.write("Late", Value{Handle: 0x3333, Count: 1, Data: make([]byte, 4)}), cip.StatusPrivilegeViolation)
}

// wideTemplate has BOOLs in a DINT host, as the control words of predefined
// structures, next to an array of BOOL.
func wideTemplate() Template {
	bit := func(name string, n uint16) Member {
		return Member{Name: name, Type: NewAtomicType(cip.TypeBOOL, 0, 0), Info: n, Offset: 4}
	}
	return Template{ID: 0x40, Name: "Wide", Handle: 0x4444, Size: 16, Members: []Member{
		{Name: "Pre", Type: NewAtomicType(cip.TypeDINT, 0, 0)}, {Name: "ZZZZZZZZZZWide1", Type: NewAtomicType(cip.TypeDINT, 0, 0), Offset: 4},
		bit("B0", 0), bit("B7", 7), bit("B8", 8), bit("B15", 15), bit("B16", 16), bit("B29", 29), bit("B31", 31),
		{Name: "Arr", Type: NewAtomicType(cip.TypeBOOL, 1, 0), Info: 40, Offset: 8},
	}}
}

// A BOOL member is one BOOL at every bit of its host, by its name and by an
// alias, and the same bit in the decoded structure.
func TestTagServerWideBits(t *testing.T) {
	h := newHarness(t)
	wide := wideTemplate()
	must(t, h.ts.AddTemplate(wide))
	must(t, h.ts.AddStructTag("W", wide.ID, 2))
	for _, m := range wide.Members[2:9] {
		alias := "Alias" + m.Name
		must(t, h.ts.AddAlias(alias, "W[1]."+m.Name))
		must(t, h.ts.AddAlias("Again"+m.Name, alias))
		if got := h.list("")[alias]; got.Type != NewAtomicType(cip.TypeBOOL, 0, 0) || got.Dims != [3]uint32{} || h.sizes[alias] != 1 {
			t.Errorf("%s is listed as %+v with %d octets", alias, got, h.sizes[alias])
		}
		for _, name := range []string{"W[1]." + m.Name, alias, "Again" + m.Name} {
			must(t, h.ts.SetAll([]TagWrite{{"W", Value{Handle: wide.Handle, Count: 2, Data: make([]byte, 32)}}}))
			wantOK(t, name, h.write(name, ints(t, cip.TypeBOOL, 1)))
			if r := wantOK(t, name, h.read(name, 1)); !bytes.Equal(r.Data, []byte{0xC1, 0, 1}) {
				t.Errorf("%s: % X", name, r.Data)
			}
			wantBeyond(t, name, h.read(name, 2))
			wantStatus(t, name, h.write(name, Value{Type: cip.TypeBOOL, Count: 1}), cip.StatusNotEnoughData)
			wantStatus(t, name, h.read(name+"[0]", 1), cip.StatusPathSegmentError)
			wantStatus(t, name, h.write(name, ints(t, cip.TypeDWORD, 1)), cip.StatusGeneralError, ExtTypeMismatch)
			v, err := h.ts.Get("W")
			must(t, err)
			want := make([]byte, 32)
			want[16+4+m.Info/8] = 1 << (m.Info % 8)
			if !bytes.Equal(v.Data, want) {
				t.Errorf("%s: the tag is % X, want % X", name, v.Data, want)
			}
			fields, err := wide.Decode(v.Data[16:], nil)
			must(t, err)
			for _, f := range fields {
				if b, _ := f.Value.Bool(0); f.Value.Type == cip.TypeBOOL && b != (f.Name == m.Name) {
					t.Errorf("%s: %s decodes as %v", name, f.Name, b)
				}
			}
			wantOK(t, name, h.write(name, ints(t, cip.TypeBOOL, 0)))
			if v, _ := h.ts.Get("W"); !bytes.Equal(v.Data, make([]byte, 32)) {
				t.Errorf("%s: cleared, the tag is % X", name, v.Data)
			}
		}
	}
	if err := h.ts.AddAlias("Below", "W[0].B31.0"); !errors.Is(err, ethernetip.ErrInvalidOption) {
		t.Errorf("a bit of a BOOL: %v", err)
	}
	// An array of BOOL stays one of DWORDs.
	must(t, h.ts.AddAlias("Arr", "W[0].Arr"))
	wantOK(t, "array", h.write("Arr[1]", ints(t, cip.TypeDWORD, 0x80)))
	if got := h.list("")["Arr"]; got.Type != NewAtomicType(cip.TypeDWORD, 1, 0) || got.Dims[0] != 40 {
		t.Errorf("Arr is listed as %+v", got)
	}

	// The access of one bit is its own; the bits beside it stay as they were.
	on := ints(t, cip.TypeBOOL, 1)
	must(t, h.ts.SetMemberAccess(wide.ID, "B29", AccessReadOnly))
	must(t, h.ts.SetMemberAccess(wide.ID, "B15", AccessNone))
	for _, name := range []string{"W[1].B29", "AliasB29", "AgainB29"} {
		wantOK(t, name, h.read(name, 1))
		wantStatus(t, name, h.write(name, on), cip.StatusPrivilegeViolation)
	}
	for _, name := range []string{"W[1].B15", "AliasB15", "AgainB15"} {
		wantStatus(t, name, h.read(name, 1), cip.StatusPrivilegeViolation)
		wantStatus(t, name, h.write(name, on), cip.StatusPrivilegeViolation)
	}
	for _, name := range []string{"W[1].B8", "AliasB31", "AgainB16"} {
		wantOK(t, name, h.write(name, on))
	}
	wantStatus(t, "whole", h.read("W", 1), cip.StatusPrivilegeViolation)
	l := h.list("")
	if _, ok := l["AliasB15"]; ok || l["AliasB29"].Access != AccessReadOnly || l["AliasB31"].Access != AccessReadWrite {
		t.Errorf("listed %+v", l)
	}
	if v, _ := h.ts.Get("W"); !bytes.Equal(v.Data[20:24], []byte{0, 1, 1, 0x80}) {
		t.Errorf("the host is % X", v.Data[20:24])
	}
}

func TestTagServerConstant(t *testing.T) {
	h := newHarness(t)
	h.ts.CheckWrite(func(context.Context, string, Value) cip.GeneralStatus {
		t.Error("CheckWrite asked about a constant")
		return 0
	})
	must(t, h.ts.SetConstant("COUNT", true))
	must(t, h.ts.Set("Count", ints(t, cip.TypeDINT, 5)))
	wantStatus(t, "write", h.write("Count", ints(t, cip.TypeDINT, 6)), cip.StatusPrivilegeViolation)
	wantOK(t, "read", h.read("Count", 1))
	h.ts.CheckWrite(nil)
	must(t, h.ts.SetConstant("Count", false))
	wantOK(t, "write", h.write("Count", ints(t, cip.TypeDINT, 6)))
	// One that becomes a constant while CheckWrite is asked is not written.
	h.ts.CheckWrite(func(context.Context, string, Value) cip.GeneralStatus { _ = h.ts.SetConstant("Count", true); return 0 })
	wantStatus(t, "meanwhile", h.write("Count", ints(t, cip.TypeDINT, 7)), cip.StatusPrivilegeViolation)
	if v, _ := h.ts.Get("Count"); v.Data[0] != 6 {
		t.Errorf("Count %v", v)
	}
}

// The application hears one name for one storage, so that a check on a tag
// cannot be passed by under an alias.
func TestTagServerAliasChecks(t *testing.T) {
	h := newHarness(t)
	must(t, h.ts.AddAlias("Program:Main.Alias", "Outs[1].In.A"))
	must(t, h.ts.AddAlias("Bit", "Program:Main.Local.3"))
	var names []string
	h.ts.CheckRead(func(n string) cip.GeneralStatus { names = append(names, "read "+n); return 0 })
	h.ts.CheckWrite(func(_ context.Context, n string, v Value) cip.GeneralStatus {
		names = append(names, fmt.Sprintf("check %s %d", n, len(v.Data)))
		return 0
	})
	h.ts.OnWrite(func(n string) { names = append(names, "written "+n) })
	wantOK(t, "read", h.read("Program:Main.Alias", 1))
	wantOK(t, "write", h.write("Program:Main.Alias", ints(t, cip.TypeINT, 1)))
	wantOK(t, "write", h.write("Bit", ints(t, cip.TypeBOOL, 1)))
	want := []string{"read Outs", "check Outs 232", "written Outs", "check Program:Main.Local 1", "written Program:Main.Local"}
	if !slices.Equal(names, want) {
		t.Errorf("%q, want %q", names, want)
	}
}

func TestTagServerSetAll(t *testing.T) {
	h := newHarness(t)
	must(t, h.ts.AddAlias("Alias", "Big[3]"))
	before, _ := h.ts.Get("Big")
	good := []TagWrite{
		{"Count", ints(t, cip.TypeDINT, 5)}, {"Alias", ints(t, cip.TypeINT, 6)}, {"Big[4]", ints(t, cip.TypeINT, 7, 8)}, {"Count.31", ints(t, cip.TypeBOOL, 1)},
		{"Outs[1].In.A", ints(t, cip.TypeINT, 9)}, {"Program:Main.Local", ints(t, cip.TypeSINT, 10)}, {"Bits[1]", ints(t, cip.TypeDWORD, 11)},
	}
	for _, bad := range []TagWrite{
		{"Nope", ints(t, cip.TypeDINT, 1)}, {"Big[", ints(t, cip.TypeINT, 1)}, {"Big[1000]", ints(t, cip.TypeINT, 1)}, {"Count.32", ints(t, cip.TypeBOOL, 1)},
		{"Count", ints(t, cip.TypeINT, 1)}, {"Alias", ints(t, cip.TypeINT, 1, 2)}, {"Big[999]", ints(t, cip.TypeINT, 1, 2)}, {"Count", Value{Type: cip.TypeDINT, Count: 1}},
		{"Count", Value{Type: cip.TypeDINT}}, {"Outs", Value{Handle: 1, Count: 1, Data: make([]byte, 116)}},
	} {
		if err := h.ts.SetAll(append(slices.Clone(good), bad)); err == nil {
			t.Errorf("%+v is taken", bad)
		}
		if v, _ := h.ts.Get("Big"); !bytes.Equal(v.Data, before.Data) {
			t.Fatalf("%+v: some values are set", bad)
		}
	}
	mark := h.ts.ChangeMark()
	must(t, h.ts.SetAll(good))
	if v, _ := h.ts.Get("Big"); !bytes.Equal(v.Data[6:12], words(6, 7, 8)) {
		t.Errorf("Big % X", v.Data[6:12])
	}
	if v, _ := h.ts.Get("Count"); !bytes.Equal(v.Data, []byte{5, 0, 0, 0x80}) {
		t.Errorf("Count % X", v.Data)
	}
	if h.ts.ChangeMark() != mark {
		t.Error("a value changes the mark")
	}
	must(t, h.ts.SetAll(nil))
}

// CheckAll takes what logic could set and sets nothing; SetAllAt sets it only
// while the tags are the ones that were checked.
func TestTagServerSetAllAt(t *testing.T) {
	h := newHarness(t)
	must(t, h.ts.AddTag("Hidden", cip.TypeDINT))
	must(t, h.ts.SetAccess("Hidden", AccessNone))
	must(t, h.ts.AddTag("Fixed", cip.TypeDINT))
	must(t, h.ts.AddAlias("Same", "Fixed"))
	must(t, h.ts.SetConstant("Fixed", true))
	values := []TagWrite{{"Count", ints(t, cip.TypeDINT, 5)}, {"Hidden", ints(t, cip.TypeDINT, 6)}}
	count := func(want int64) {
		t.Helper()
		v, _ := h.ts.Get("Count")
		if n, err := v.Int(0); err != nil || n != want {
			t.Errorf("Count %d, %v, want %d", n, err, want)
		}
	}
	must(t, h.ts.SetAll([]TagWrite{{"Count", ints(t, cip.TypeDINT, 1)}}))
	mark, err := h.ts.CheckAll(values)
	if err != nil || mark != h.ts.ChangeMark() {
		t.Fatalf("%+v, %v", mark, err)
	}
	count(1)
	for _, bad := range []TagWrite{{"Fixed", ints(t, cip.TypeDINT, 1)}, {"Same", ints(t, cip.TypeDINT, 1)}, {"Same.3", ints(t, cip.TypeBOOL, 1)}, {"Nope", ints(t, cip.TypeDINT, 1)}} {
		if m, err := h.ts.CheckAll(append(slices.Clone(values), bad)); !errors.Is(err, ethernetip.ErrInvalidOption) || m != (ChangeMark{}) {
			t.Errorf("%s: %+v, %v", bad.Tag, m, err)
		}
	}
	must(t, h.ts.SetAllAt(mark, values))
	count(5)
	if err := h.ts.SetAllAt(mark, []TagWrite{{"Count", ints(t, cip.TypeDINT, 7)}, {"Nope", ints(t, cip.TypeDINT, 7)}}); !errors.Is(err, ethernetip.ErrInvalidOption) {
		t.Error(err)
	}
	count(5)
	must(t, h.ts.SetConstant("Count", true))
	if err := h.ts.SetAllAt(mark, []TagWrite{{"Count", ints(t, cip.TypeDINT, 8)}}); !errors.Is(err, ErrChanged) {
		t.Error(err)
	}
	count(5)
}

func TestTagServerSetAllConcurrent(t *testing.T) {
	h := newHarness(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range int64(2000) {
			_ = h.ts.SetAll([]TagWrite{{"Big[0]", ints(t, cip.TypeINT, i)}, {"Big[999]", ints(t, cip.TypeINT, i)}})
		}
	}()
	for {
		select {
		case <-done:
			return
		default:
		}
		if v, _ := h.ts.Get("Big"); !bytes.Equal(v.Data[:2], v.Data[1998:]) {
			t.Fatalf("half of the values: % X, % X", v.Data[:2], v.Data[1998:])
		}
	}
}

func TestTagServerReplace(t *testing.T) {
	h := newHarness(t, WithProgramName("first"))
	next := func(name string) *TagServer {
		ts := NewTagServer(WithProgramName(name))
		must(t, ts.AddTag("Speed", cip.TypeREAL))
		must(t, ts.AddTag("Count", cip.TypeINT))
		must(t, ts.AddAlias("Alias", "Count"))
		must(t, ts.Set("Count", ints(t, cip.TypeINT, 12)))
		must(t, ts.SetAccess("Speed", AccessReadOnly))
		return ts
	}
	seen := map[ChangeMark]bool{h.ts.ChangeMark(): true}
	for i, name := range []string{"second", "third", "third"} {
		with := next(name)
		must(t, h.ts.Replace(with))
		if mark := h.ts.ChangeMark(); seen[mark] {
			t.Errorf("replacement %d has a mark that was there before", i)
		} else {
			seen[mark] = true
		}
		if len(with.tags) != 0 || with.ChangeMark() == NewTagServer().ChangeMark() {
			t.Error("the other server is not empty with a new mark")
		}
		// What the other server gets after it is its own.
		must(t, with.AddTag("Count", cip.TypeSINT))
		must(t, with.SetAccess("Count", AccessNone))
		must(t, with.Set("Count", ints(t, cip.TypeSINT, 99)))
		if with.programName != name {
			t.Errorf("the other server's program name is %q", with.programName)
		}
	}
	if r := wantOK(t, "new type", h.read("Alias", 1)); !bytes.Equal(r.Data, []byte{0xC3, 0, 12, 0}) {
		t.Errorf("% X", r.Data)
	}
	wantStatus(t, "gone", h.read("Big", 1), cip.StatusPathDestinationUnknown)
	wantStatus(t, "gone template", h.do(cip.Request{Service: cip.ServiceGetAttributeList, Path: cip.ObjectPath(cip.ClassTemplate, 0x20), Data: words(1, 1)}, true), cip.StatusPathDestinationUnknown)
	if l := h.list(""); len(l) != 3 || l["Speed"].Access != AccessReadOnly {
		t.Errorf("list %+v", l)
	}
	r := wantOK(t, "name", h.do(cip.Request{Service: cip.ServiceGetAttributesAll, Path: cip.ObjectPath(cip.ClassProgramName, 1)}, true))
	if !strings.Contains(string(r.Data), "third") {
		t.Errorf("program name % X", r.Data)
	}
	for _, with := range []*TagServer{nil, h.ts} {
		if err := h.ts.Replace(with); !errors.Is(err, ethernetip.ErrInvalidOption) {
			t.Errorf("%v", err)
		}
	}
}

// A request that a check holds while the database is replaced touches neither
// the old one nor the new one.
func TestTagServerReplaceMeanwhile(t *testing.T) {
	h := newHarness(t)
	swap := func() {
		with := NewTagServer()
		must(t, with.AddTag("Count", cip.TypeDINT))
		must(t, h.ts.Replace(with))
	}
	h.ts.CheckRead(func(string) cip.GeneralStatus { swap(); return 0 })
	h.ts.CheckWrite(func(context.Context, string, Value) cip.GeneralStatus { swap(); return 0 })
	h.ts.OnWrite(func(string) { t.Error("OnWrite for a write that did not take effect") })
	wantStatus(t, "read", h.read("Count", 1), cip.StatusDeviceStateConflict)
	wantStatus(t, "write", h.write("Count", ints(t, cip.TypeDINT, 5)), cip.StatusDeviceStateConflict)
	if v, _ := h.ts.Get("Count"); !reflect.DeepEqual(v.Data, make([]byte, 4)) {
		t.Errorf("Count %v", v)
	}
}

// Everything a project declares changes the mark; what stays the same does
// not.
func TestTagServerMark(t *testing.T) {
	h := newHarness(t)
	mark := h.ts.ChangeMark()
	for i, step := range []struct {
		changes bool
		do      func() error
	}{
		{true, func() error { return h.ts.AddAlias("Alias", "Count") }},
		{false, func() error { _ = h.ts.AddAlias("Alias", "Speed"); return nil }},
		{true, func() error { return h.ts.SetConstant("Count", true) }},
		{false, func() error { return h.ts.SetConstant("Count", true) }},
		{false, func() error { return h.ts.SetMemberAccess(0x10, "A", AccessReadWrite) }},
		{true, func() error { return h.ts.SetMemberAccess(0x10, "A", AccessReadOnly) }},
		{false, func() error { return h.ts.SetMemberAccess(0x10, "a", AccessReadOnly) }},
		{true, func() error { return h.ts.Replace(NewTagServer()) }},
	} {
		must(t, step.do())
		if now := h.ts.ChangeMark(); (now != mark) != step.changes {
			t.Errorf("step %d: changed %v", i, now != mark)
		} else {
			mark = now
		}
	}
}
