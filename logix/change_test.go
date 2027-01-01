// SPDX-License-Identifier: MIT

package logix

import (
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/internal/testenv"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The example of 1756-PM020H-EN-P, page 52. The page prints a count of 2
// before its five attributes, which the recorded controllers do not do; the
// count here is 5.
const manualMark = "0500 0100 0000 0500 0200 0000 0100 0300 0000 03B280C5 0400 0000 03B280C5 0A00 0000 F8DE47B8"

func markReply(m ChangeMark) cip.Response {
	d := []byte{5, 0}
	d = cip.AppendUint16(append(d, 1, 0, 0, 0), m.Attr1)
	d = cip.AppendUint16(append(d, 2, 0, 0, 0), m.Attr2)
	d = cip.AppendUint32(append(d, 3, 0, 0, 0), m.Attr3)
	d = cip.AppendUint32(append(d, 4, 0, 0, 0), m.Attr4)
	return ok(cip.AppendUint32(append(d, 10, 0, 0, 0), m.Attr10)...)
}

func TestReadChangeMark(t *testing.T) {
	d := &fakeDoer{t: t, resps: []cip.Response{ok(unhex(t, manualMark)...)}}
	m, err := testenv.Must(New(d)).ReadChangeMark(ctx)
	want := ChangeMark{Attr1: 5, Attr2: 1, Attr3: 0xC580B203, Attr4: 0xC580B203, Attr10: 0xB847DEF8}
	if err != nil || m != want {
		t.Fatalf("%+v %v, want %+v", m, err, want)
	}
	// The request of page 52, with the 8-bit instance segment that the
	// recorded clients send.
	if b, err := d.reqs[0].Encode(); err != nil || hex.EncodeToString(b) != "030220ac24010500010002000300"+"04000a00" {
		t.Fatalf("request %x %v", b, err)
	}
	for name, c := range map[string]struct {
		resp cip.Response
		want error
	}{
		"count 2":   {ok(append([]byte{2}, unhex(t, manualMark)[1:]...)...), ethernetip.ErrProtocol},
		"short":     {ok(unhex(t, manualMark)[:30]...), ethernetip.ErrProtocol},
		"empty":     {ok(), ethernetip.ErrProtocol},
		"twice":     {ok(unhex(t, "0500 0100 0000 0500 0100 0000 0500 0300 0000 00000000 0400 0000 00000000 0A00 0000 00000000")...), ethernetip.ErrProtocol},
		"other":     {ok(unhex(t, "0500 0700 0000 0500")...), ethernetip.ErrProtocol},
		"attribute": {ok(unhex(t, "0500 0100 1400")...), ethernetip.ErrProtocol},
		"download":  {cip.Response{Status: cip.StatusPathDestinationUnknown}, ErrNoChangeMark},
		"service":   {cip.Response{Status: cip.StatusServiceNotSupported}, ErrNoChangeMark},
		"object":    {cip.Response{Status: cip.StatusObjectDoesNotExist}, ErrNoChangeMark}, // cB-Sigma enip v0.2.1
	} {
		if _, err := testenv.Must(New(&fakeDoer{t: t, resps: []cip.Response{c.resp}})).ReadChangeMark(ctx); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	locked := &fakeDoer{t: t, resps: []cip.Response{{Status: cip.StatusDeviceStateConflict}}}
	if m, err := testenv.Must(New(locked)).ReadChangeMark(ctx); err != nil || m != (ChangeMark{Locked: true}) {
		t.Errorf("locked: %+v %v", m, err)
	}
	other := &fakeDoer{t: t, resps: []cip.Response{{Status: cip.StatusResourceUnavailable}}}
	if _, err := testenv.Must(New(other)).ReadChangeMark(ctx); err == nil || errors.Is(err, ErrNoChangeMark) {
		t.Errorf("another status: %v", err)
	}
}

// Every one of the five attributes counts, a lock and an unlock are changes
// (page 53), and 0x05 drops what is held.
func TestCheckChanges(t *testing.T) {
	base := ChangeMark{1, 2, 3, 4, 5, false}
	steps := []struct {
		name    string
		resp    cip.Response
		changed bool
		err     error
	}{
		{"first", markReply(base), true, nil},
		{"same", markReply(base), false, nil},
		{"attribute 1", markReply(ChangeMark{9, 2, 3, 4, 5, false}), true, nil},
		{"back", markReply(base), true, nil},
		{"attribute 2", markReply(ChangeMark{1, 9, 3, 4, 5, false}), true, nil},
		{"attribute 3", markReply(ChangeMark{1, 9, 9, 4, 5, false}), true, nil},
		{"attribute 4", markReply(ChangeMark{1, 9, 9, 9, 5, false}), true, nil},
		{"attribute 10", markReply(ChangeMark{1, 9, 9, 9, 9, false}), true, nil},
		{"locked", cip.Response{Status: cip.StatusDeviceStateConflict}, true, nil},
		{"still locked", cip.Response{Status: cip.StatusDeviceStateConflict}, false, nil},
		{"unlocked", markReply(base), true, nil},
		{"busy", cip.Response{Status: cip.StatusResourceUnavailable}, false, ethernetip.ErrProtocol},
		{"after busy", markReply(base), false, nil},
		{"download", cip.Response{Status: cip.StatusPathDestinationUnknown}, true, ErrNoChangeMark},
		{"after the download", markReply(base), true, nil},
	}
	d := &fakeDoer{t: t}
	c := testenv.Must(New(d))
	for _, s := range steps {
		d.resps = []cip.Response{s.resp}
		c.mu.Lock()
		c.templates[0x123] = &Template{ID: 0x123}
		c.tagLists[""] = heldTags{tags: []Tag{{Name: "X"}}}
		c.mu.Unlock()
		changed, err := c.CheckChanges(ctx)
		if changed != s.changed || (err != nil) != (s.err != nil) {
			t.Errorf("%s: changed %v %v", s.name, changed, err)
		}
		if errors.Is(s.err, ErrNoChangeMark) && !errors.Is(err, ErrNoChangeMark) {
			t.Errorf("%s: %v", s.name, err)
		}
		if held := c.templates[0x123] != nil && len(c.tagLists) == 1; held == s.changed {
			t.Errorf("%s: held %v after changed %v", s.name, held, changed)
		}
	}
}

// sessionDoer has a session as a *client.Client has.
type sessionDoer struct {
	fakeDoer
	session uint32
	during  func()
}

func (s *sessionDoer) Session() uint32 { return s.session }

func (s *sessionDoer) Do(ctx context.Context, req cip.Request) (cip.Response, error) {
	if s.during != nil {
		s.during()
	}
	return s.fakeDoer.Do(ctx, req)
}

// What was read ends with the session it was read over, and a reply that a
// change overtook is not kept.
func TestHeldTemplatesEndWithSession(t *testing.T) {
	tm, _ := testTemplates()
	def := func() []cip.Response { return []cip.Response{templateAttrs(&tm), ok(tm.definition()...)} }
	d := &sessionDoer{fakeDoer: fakeDoer{t: t}, session: 7}
	c := testenv.Must(New(d))
	read := func(want int) {
		t.Helper()
		d.reqs, d.resps = nil, def()
		if _, err := c.Template(ctx, tm.ID); err != nil {
			t.Fatal(err)
		}
		if len(d.reqs) != want {
			t.Fatalf("%d requests, want %d", len(d.reqs), want)
		}
	}
	read(2)
	read(0)
	d.session = 8
	read(2)
	read(0)
	c.Refresh()
	d.during = c.Refresh
	read(2)
	d.during = nil
	read(2)
	read(0)
}

func TestTagServerChangeObject(t *testing.T) {
	h := newHarness(t)
	list := func(ids ...uint16) cip.Response {
		d := le16(uint16(len(ids)))
		for _, id := range ids {
			d = append(d, le16(id)...)
		}
		return h.do(cip.Request{Service: cip.ServiceGetAttributeList, Path: cip.ObjectPath(classChange, 1), Data: d}, true)
	}
	r := list(1, 2, 3, 4, 10)
	m, err := decodeChangeMark(r.Data)
	if !r.OK() || err != nil || m != h.ts.ChangeMark() {
		t.Fatalf("%+v %+v %v", r, m, err)
	}
	// Changes of the schema change it, a value does not.
	step := func(name string, f func() error, change bool) {
		t.Helper()
		before := h.ts.ChangeMark()
		must(t, f())
		if got := h.ts.ChangeMark() != before; got != change {
			t.Errorf("%s: changed %v", name, got)
		}
	}
	v, _ := Ints(cip.TypeDINT, 5)
	step("value", func() error { return h.ts.Set("Count", v) }, false)
	step("tag", func() error { return h.ts.AddTag("Fresh", cip.TypeDINT) }, true)
	step("template", func() error {
		return h.ts.AddTemplate(Template{ID: 0x777, Name: "Fresh", Handle: 0x7777, Size: 4, Members: []Member{{Name: "A", Type: NewAtomicType(cip.TypeDINT, 0, 0)}}})
	}, true)
	step("access", func() error { return h.ts.SetAccess("Fresh", AccessReadOnly) }, true)
	step("same access", func() error { return h.ts.SetAccess("Fresh", AccessReadOnly) }, false)
	// Two databases of the same number of changes differ.
	a, b := NewTagServer(), NewTagServer()
	must(t, a.AddTag("A", cip.TypeDINT))
	must(t, b.AddTag("A", cip.TypeREAL))
	if a.ChangeMark() == b.ChangeMark() {
		t.Error("two databases with one mark")
	}
	// Attributes that no source explains, and malformed requests.
	if r := list(1, 5); r.Status != cip.StatusAttributeListError {
		t.Errorf("attribute 5: %+v", r)
	}
	many := make([]uint16, 1200)
	for i := range many {
		many[i] = 10
	}
	wantStatus(t, "repeated", list(many...), cip.StatusReplyDataTooLarge)
	req := func(service cip.Service, inst uint32, data ...byte) cip.Response {
		return h.do(cip.Request{Service: service, Path: cip.ObjectPath(classChange, inst), Data: data}, true)
	}
	wantStatus(t, "instance 2", req(cip.ServiceGetAttributeList, 2, 1, 0, 1, 0), cip.StatusPathDestinationUnknown)
	wantStatus(t, "service", req(cip.ServiceGetAttributesAll, 1), cip.StatusServiceNotSupported)
	wantStatus(t, "no data", req(cip.ServiceGetAttributeList, 1), cip.StatusNotEnoughData)
	wantStatus(t, "count", req(cip.ServiceGetAttributeList, 1, 9, 0, 1, 0), cip.StatusNotEnoughData)
}

func TestTagServerSetAccess(t *testing.T) {
	h := newHarness(t)
	v, _ := Ints(cip.TypeDINT, 77)
	for _, a := range []ExternalAccess{AccessUnknown, AccessNone + 1} {
		if err := h.ts.SetAccess("Count", a); !errors.Is(err, ethernetip.ErrInvalidOption) {
			t.Errorf("access %d: %v", a, err)
		}
	}
	if err := h.ts.SetAccess("Nope", AccessNone); !errors.Is(err, ethernetip.ErrInvalidOption) {
		t.Errorf("unknown tag: %v", err)
	}
	must(t, h.ts.SetAccess("COUNT", AccessReadOnly))
	if r := h.read("Count", 1); !r.OK() {
		t.Fatalf("read only, read: %+v", r)
	}
	wantStatus(t, "read only", h.write("Count", v), cip.StatusPrivilegeViolation)
	inst := h.ts.tags["count"].inst
	byInst := func(s cip.Service, data []byte) cip.Response {
		return h.do(cip.Request{Service: s, Path: cip.ObjectPath(cip.ClassSymbol, inst), Data: data}, true)
	}
	wantStatus(t, "read only by instance", byInst(cip.ServiceReadModifyWriteTag, cat(le16(4), make([]byte, 8))), cip.StatusPrivilegeViolation)
	must(t, h.ts.SetAccess("Count", AccessNone))
	wantStatus(t, "none", h.read("Count", 1), cip.StatusPathDestinationUnknown)
	wantStatus(t, "none, write", h.write("Count", v), cip.StatusPathDestinationUnknown)
	wantStatus(t, "none by instance", byInst(cip.ServiceReadTag, le16(1)), cip.StatusPathDestinationUnknown)
	must(t, h.ts.SetAccess("Count", AccessReadWrite))
	if r := h.write("Count", v); !r.OK() {
		t.Fatalf("read/write: %+v", r)
	}
	// An access that changes while CheckRead or CheckWrite is asked counts.
	h.ts.CheckRead(func(string) cip.GeneralStatus { _ = h.ts.SetAccess("Count", AccessNone); return 0 })
	wantStatus(t, "none meanwhile", h.read("Count", 1), cip.StatusPathDestinationUnknown)
	h.ts.CheckRead(nil)
	for a, st := range map[ExternalAccess]cip.GeneralStatus{AccessNone: cip.StatusPathDestinationUnknown, AccessReadOnly: cip.StatusPrivilegeViolation} {
		must(t, h.ts.SetAccess("Count", AccessReadWrite))
		h.ts.CheckWrite(func(context.Context, string, Value) cip.GeneralStatus { _ = h.ts.SetAccess("Count", a); return 0 })
		wantStatus(t, "write meanwhile "+a.String(), h.write("Count", v), st)
	}
}
