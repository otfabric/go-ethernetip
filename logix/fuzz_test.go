// SPDX-License-Identifier: MIT

package logix

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"reflect"
	"testing"

	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/client"
	"github.com/otfabric/go-ethernetip/internal/testenv"
	"github.com/otfabric/go-ethernetip/server"
)

// fuzzServer returns a tag server with a few tags and templates attached
// to a server.
func fuzzServer(f *testing.F) (*TagServer, *server.Server) {
	ts := NewTagServer(WithMaxReply(64))
	inner, outer := testTemplates()
	for _, err := range []error{
		ts.AddTemplate(inner),
		ts.AddTemplate(outer),
		ts.AddTemplate(wideTemplate()),
		ts.AddStructTag("Wide", 0x40),
		ts.AddTag("Count", cip.TypeDINT),
		ts.AddTag("Big", cip.TypeINT, 100),
		ts.AddTag("Grid", cip.TypeREAL, 3, 4),
		ts.AddTag("Bits", cip.TypeBOOL, 40),
		ts.AddTag("Flag", cip.TypeBOOL),
		ts.AddStructTag("Text", StringTemplate().ID),
		ts.AddStructTag("Outs", outer.ID, 2),
		ts.AddTag("Program:Main.Local", cip.TypeSINT),
		ts.AddAlias("AliasTag", "Big"),
		ts.AddAlias("AliasMember", "Outs[1].In"),
		ts.AddAlias("AliasBit", "Count.31"),
		ts.AddAlias("Program:Main.AliasOfAlias", "AliasMember.B"),
		ts.SetMemberAccess(inner.ID, "A", AccessReadOnly),
		ts.SetMemberAccess(outer.ID, "Raw", AccessNone),
		ts.SetConstant("Grid", true),
		ts.AddAlias("AliasWide", "Wide.B31"),
	} {
		if err != nil {
			f.Fatal(err)
		}
	}
	srv, err := server.New()
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { _ = srv.Close() })
	ts.Attach(srv)
	return ts, srv
}

func encodeSeed(f *testing.F, req cip.Request) {
	b, err := req.Encode()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(b, false)
	f.Add(b, true)
}

// FuzzServeSymbol sends arbitrary requests to the tag server, symbolic or
// to its objects: it must never panic.
func FuzzServeSymbol(f *testing.F) {
	ts, srv := fuzzServer(f)
	p := func(name string) cip.Path {
		tp, err := ParseTag(name)
		if err != nil {
			f.Fatal(err)
		}
		return tp.Path
	}
	for _, name := range []string{"Count", "Big[3]", "Grid[1,2]", "Bits[33]", "Outs[1].In.B", "Outs[0].Ins[1].A", "Outs[1].Flags[3]", "Outs[0].Txt.DATA[2]", "Program:Main.Local", "AliasTag[2]", "AliasMember", "AliasMember.A", "AliasBit", "Program:Main.AliasOfAlias", "Outs[0].Raw", "Wide.B29", "AliasWide"} {
		encodeSeed(f, cip.Request{Service: cip.ServiceReadTag, Path: p(name), Data: []byte{1, 0}})
		encodeSeed(f, cip.Request{Service: cip.ServiceReadTagFragmented, Path: p(name), Data: []byte{1, 0, 0, 0, 0, 0}})
		encodeSeed(f, cip.Request{Service: cip.ServiceWriteTag, Path: p(name), Data: []byte{0xC4, 0, 1, 0, 1, 2, 3, 4}})
		encodeSeed(f, cip.Request{Service: cip.ServiceWriteTagFragmented, Path: p(name), Data: []byte{0xC3, 0, 2, 0, 2, 0, 0, 0, 1, 2}})
		encodeSeed(f, cip.Request{Service: cip.ServiceReadModifyWriteTag, Path: p(name), Data: []byte{4, 0, 1, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF}})
	}
	encodeSeed(f, cip.Request{Service: cip.ServiceGetInstanceAttributeList, Path: cip.Path{cip.ClassSegment(cip.ClassSymbol), cip.InstanceSegment(0)}, Data: []byte{3, 0, 1, 0, 2, 0, 8, 0}})
	encodeSeed(f, cip.Request{Service: cip.ServiceGetInstanceAttributeList, Path: cip.Path{cip.SymbolSegment{Name: "Program:Main"}, cip.ClassSegment(cip.ClassSymbol), cip.InstanceSegment(0)}, Data: []byte{1, 0, 1, 0}})
	encodeSeed(f, cip.Request{Service: cip.ServiceReadTag, Path: append(cip.ObjectPath(cip.ClassSymbol, 2), cip.MemberSegment(1)), Data: []byte{1, 0}})
	encodeSeed(f, cip.Request{Service: cip.ServiceGetAttributeList, Path: cip.ObjectPath(cip.ClassTemplate, 0x20), Data: []byte{4, 0, 4, 0, 5, 0, 2, 0, 1, 0}})
	encodeSeed(f, cip.Request{Service: cip.ServiceReadTemplate, Path: cip.ObjectPath(cip.ClassTemplate, 0x20), Data: []byte{0, 0, 0, 0, 0xFF, 0}})
	encodeSeed(f, cip.Request{Service: cip.ServiceGetAttributesAll, Path: cip.ObjectPath(cip.ClassProgramName, 1)})

	ctx := context.Background()
	f.Fuzz(func(t *testing.T, b []byte, connected bool) {
		req, err := cip.DecodeRequest(b)
		if err != nil {
			t.Skip()
		}
		r := &server.Request{Request: req, Connected: connected}
		// Always try the symbol handler directly, as an embedder may.
		ts.ServeSymbol(ctx, r)
		if req.Path.Symbolic() || len(req.Path) == 0 {
			return
		}
		// Route to the objects as the Message Router does.
		i := 0
		l, ok := req.Path[0].(cip.LogicalSegment)
		if !ok || l.Type != cip.LogicalClass {
			return
		}
		i++
		if i < len(req.Path) {
			if in, ok := req.Path[i].(cip.LogicalSegment); ok && in.Type == cip.LogicalInstance {
				r.Instance = in.Value
				i++
			}
		}
		if i < len(req.Path) {
			if at, ok := req.Path[i].(cip.LogicalSegment); ok && at.Type == cip.LogicalAttribute && at.Value <= 0xFFFF {
				r.Attribute, r.HasAttribute = uint16(at.Value), true
				i++
			}
		}
		r.Rest = req.Path[i:]
		for _, c := range []cip.Class{cip.ClassSymbol, cip.ClassTemplate, cip.ClassProgramName} {
			srv.Object(c).ServeCIP(ctx, r)
		}
	})
}

// FuzzTemplateDecode parses arbitrary definitions and decodes arbitrary
// data with them, with a lookup that returns the template itself: it must
// never panic or recurse without end.
func FuzzTemplateDecode(f *testing.F) {
	inner, outer := testTemplates()
	f.Add(outer.definition(), uint16(len(outer.Members)), uint32(outer.Size), outerData())
	f.Add(inner.definition(), uint16(len(inner.Members)), uint32(inner.Size), []byte{1, 2, 3, 4})
	f.Add(StringTemplate().definition(), uint16(2), uint32(StringSize), make([]byte, StringSize))
	self := Template{ID: 7, Name: "Self", Size: 4, Members: []Member{{Name: "S", Type: NewStructType(7, 0)}}}
	f.Add(self.definition(), uint16(1), uint32(4), []byte{0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, def []byte, members uint16, size uint32, data []byte) {
		name, ms, err := parseDefinition(def, int(members))
		if err != nil {
			return
		}
		if len(ms) != int(members) {
			t.Fatalf("%d members of %d", len(ms), members)
		}
		tm := &Template{ID: 7, Name: name, Size: size % 4096, Members: ms}
		// Round trip through definition; a scalar BOOL member's type loses
		// its bit bits on the wire (the bit is in Info).
		name2, ms2, err := parseDefinition(tm.definition(), len(ms))
		if err == nil && name2 == name && len(ms2) == len(ms) {
			for i := range ms {
				want := ms[i].Type
				if !want.IsStruct() && want.Atomic() == cip.TypeBOOL && want.Dims() == 0 {
					want &^= 7 << 8
				}
				if ms[i].Info != ms2[i].Info || want != ms2[i].Type || ms[i].Offset != ms2[i].Offset {
					t.Fatalf("member %d: %+v != %+v", i, ms[i], ms2[i])
				}
			}
		}
		lookups := []func(uint16) *Template{
			nil,
			func(uint16) *Template { return tm },
			func(id uint16) *Template {
				if id == StringTemplate().ID {
					return StringTemplate()
				}
				return &inner
			},
		}
		for _, lk := range lookups {
			fields, err := tm.Decode(data, lk)
			if err == nil {
				for _, fl := range fields {
					_ = fl.Value.String()
				}
			}
		}
	})
}

// FuzzReadReplies drives the client's reply decoders: a Read Tag reply
// (type and data) and the Get_Attribute_List reply of a template. They
// must not panic, and an accepted reply must be consistent.
func FuzzReadReplies(f *testing.F) {
	inner, _ := testTemplates()
	f.Add([]byte{0xC4, 0, 1, 2, 3, 4})
	f.Add([]byte{0xA0, 0x02, 0xCE, 0x0F, 0, 0})
	f.Add([]byte{0xC4, 0x01, 0})
	f.Add(templateAttrs(&inner).Data)
	f.Fuzz(func(t *testing.T, b []byte) {
		if v, data, err := decodeRead(b); err == nil {
			if len(data) > len(b) || (v.Type != 0 && v.Handle != 0) {
				t.Fatalf("decodeRead %x: %+v %d octets", b, v, len(data))
			}
		}
		if a, err := decodeTemplateAttributes(b); err == nil && len(b) < 2+4*(4+2)+2*2 {
			t.Fatalf("attributes from %d octets: %+v", len(b), a)
		}
	})
}

// FuzzParseTag: any name parses or fails with ErrTagName, and an accepted
// name gives a path of non-empty symbols that encodes or fails cleanly.
func FuzzParseTag(f *testing.F) {
	for _, s := range []string{"Tag", "Program:Main.Tag[1,2].B.5", "Local:1:I.Data[0]", "Remote:12:C", "Rack_2:I", "Program:1:I", "Local::I", "A[1]]", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, name string) {
		tp, err := ParseTag(name)
		if err != nil {
			if !errors.Is(err, ErrTagName) {
				t.Fatalf("%q: %v", name, err)
			}
			return
		}
		if len(tp.Path) == 0 || tp.Bit < -1 || tp.Bit > 63 {
			t.Fatalf("%q: %+v", name, tp)
		}
		if s, ok := tp.Path[0].(cip.SymbolSegment); !ok || s.Name == "" {
			t.Fatalf("%q: first segment %#v", name, tp.Path[0])
		}
		if _, err := tp.Path.Encode(); err != nil && !errors.Is(err, cip.ErrMalformed) {
			t.Fatalf("%q: encode: %v", name, err)
		}
	})
}

// FuzzChangeMark: any reply decodes or fails, and an accepted one has the
// five attributes in full.
func FuzzChangeMark(f *testing.F) {
	f.Add([]byte{5, 0, 1, 0, 0, 0, 7, 0, 2, 0, 0, 0, 1, 0, 3, 0, 0, 0, 0x53, 0x43, 0x97, 0x19, 4, 0, 0, 0, 0xAE, 0xB8, 0x96, 0x19, 10, 0, 0, 0, 0x4C, 0x1D, 0x97, 0x34})
	f.Add([]byte{5, 0, 1, 0, 0x14, 0})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		if m, err := decodeChangeMark(b); err == nil && len(b) < 2+5*4+2*2+3*4 {
			t.Fatalf("%x: %+v", b, m)
		}
	})
}

// noObjects answers every request with status 0x05.
type noObjects struct{}

func (noObjects) Do(_ context.Context, req cip.Request) (cip.Response, error) {
	resp := cip.Response{Service: req.Service, Status: cip.StatusPathDestinationUnknown}
	return resp, client.ResponseError(req, resp)
}

// FuzzBind binds a Go type to an arbitrary template: it binds or fails, and
// when it binds, a value decoded from any octets and encoded over them gives
// the same octets: no field reads or writes what is another's.
func FuzzBind(f *testing.F) {
	seed := func(size uint16, words ...uint16) {
		b := binary.LittleEndian.AppendUint16(nil, size)
		for _, w := range words {
			b = binary.LittleEndian.AppendUint16(b, w)
		}
		f.Add(b, bytes.Repeat([]byte{0x5A}, 64))
	}
	seed(32, 0, 0xC2, 0, 0, 0xC1, 0, 1, 0xC1, 0, 3, 0x20C3, 4, 0, 0xC4, 12)
	seed(32, 0, 0xC2, 0, 0, 0xC1, 0, 0, 0xC1, 0, 3, 0x20C3, 1, 0, 0xC4, 0xFFFE)
	f.Fuzz(func(t *testing.T, b, data []byte) {
		if len(b) < 2+5*6 {
			return
		}
		tm := Template{ID: 0x200, Name: "T", Handle: 0x1234, Size: uint32(binary.LittleEndian.Uint16(b) % 256)}
		for i, name := range []string{"ZZZZZZZZZZT0", "A", "B", "C", "D"} {
			m := b[2+6*i:]
			tm.Members = append(tm.Members, Member{Name: name, Info: binary.LittleEndian.Uint16(m),
				Type: SymbolType(binary.LittleEndian.Uint16(m[2:])), Offset: uint32(binary.LittleEndian.Uint16(m[4:]))})
		}
		c := testenv.Must(New(noObjects{}))
		c.templates[tm.ID] = &tm
		c.tagLists[""] = heldTags{tags: []Tag{{Instance: 1, Name: "X", Type: NewStructType(tm.ID, 0), Access: AccessReadWrite}}, access: true}
		type goType struct {
			A, B bool
			C    [3]int16
			D    int32
		}
		bd, err := Bind[goType](ctx, c, "X", WithoutChangeCheck())
		if err != nil {
			return
		}
		raw := make([]byte, tm.Size)
		copy(raw, data)
		var v goType
		if err := bd.root.decodeValue(reflect.ValueOf(&v).Elem(), bd.root.value(raw)); err != nil {
			t.Fatal(err)
		}
		out, err := bd.root.encodeValue(reflect.ValueOf(&v).Elem(), raw)
		if err != nil || !bytes.Equal(out.Data, raw) {
			t.Fatalf("%+v: % x became % x (%v)", tm, raw, out.Data, err)
		}
	})
}
