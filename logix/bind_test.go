// SPDX-License-Identifier: MIT

package logix

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/client"
	"github.com/otfabric/go-ethernetip/internal/testenv"
)

func atom(name string, t cip.DataType, info, off int) Member {
	d := 0
	if info > 0 && t != cip.TypeBOOL {
		d = 1
	}
	return Member{Name: name, Type: NewAtomicType(t, d, 0), Info: uint16(info), Offset: uint32(off)}
}

func nested(name string, id uint16, n, off int) Member {
	d := 0
	if n > 0 {
		d = 1
	}
	return Member{Name: name, Type: NewStructType(id, d), Info: uint16(n), Offset: uint32(off)}
}

// The structures of 1756-PM020H: STRUCT_B with its template (page 48) and
// STRUCT_A, whose offsets follow from its octets (pages 61 and 62).
var (
	structB = Template{ID: 0x2E9, Name: "STRUCT_B", Handle: 0x9ECD, Size: 32, Members: []Member{
		atom("ZZZZZZZZZZSTRUCT_B0", cip.TypeSINT, 0, 0), atom("pilot_on", cip.TypeBOOL, 0, 0),
		atom("hourlyCount", cip.TypeINT, 12, 4), atom("rate", cip.TypeREAL, 0, 28)}}
	structA = Template{ID: 0x2EA, Name: "STRUCT_A", Handle: 0xFAC1, Size: 16, Members: []Member{
		atom("ZZZZZZZZZZSTRUCT_A0", cip.TypeSINT, 0, 0), atom("limit4", cip.TypeBOOL, 0, 0), atom("limit7", cip.TypeBOOL, 1, 0),
		atom("travel", cip.TypeDINT, 0, 4), atom("errors", cip.TypeSINT, 0, 8), atom("wear", cip.TypeREAL, 0, 12)}}
	timerT = Template{ID: 0xF83, Name: "TIMER", Handle: 0x0F83, Size: 12, Members: []Member{
		atom("CTL", cip.TypeDWORD, 0, 0), atom("PRE", cip.TypeDINT, 0, 4), atom("ACC", cip.TypeDINT, 0, 8),
		atom("EN", cip.TypeBOOL, 7, 3), atom("TT", cip.TypeBOOL, 6, 3), atom("DN", cip.TypeBOOL, 5, 3)}}
	aoiT = Template{ID: 0x300, Name: "Valve", Handle: 0x3000, Size: 8, Members: []Member{
		atom("__hidden", cip.TypeDINT, 0, 0), atom("Pos", cip.TypeDINT, 0, 4)}}
	// A type of our own: everything Bind takes, in one.
	motorT = Template{ID: 0x301, Name: "Motor", Handle: 0x3010, Size: 64, Members: []Member{
		atom("Speed", cip.TypeREAL, 0, 0), nested("Part", structA.ID, 2, 4), atom("Bits", cip.TypeDWORD, 2, 36),
		atom("Total", cip.TypeLINT, 0, 48), atom("Kind", cip.TypeUINT, 0, 56)}}
	mixedT = Template{ID: 0x302, Name: "Mixed", Handle: 0x3020, Size: 104, Members: []Member{
		nested("Dwell", timerT.ID, 0, 0), nested("Label", StringTemplate().ID, 0, 12), atom("N", cip.TypeDINT, 0, 100)}}
)

type goB struct {
	Pilot  bool      `logix:"pilot_on"`
	Hourly [12]int16 `logix:"hourlyCount"`
	Rate   float32
	Note   string `logix:"-"`
}

type goA struct {
	Limit4, Limit7 bool
	Travel         int32
	Errors         int8
	Wear           float32
}

type motor struct {
	Kind  uint16 // the order of the fields does not matter
	Speed float32
	Part  [2]goA
	Bits  [64]bool
	Total int64
}

type mixed struct {
	Dwell Timer
	Label string
	N     int32
}

func boundServer(t *testing.T) (*TagServer, *Client, *client.Client) {
	t.Helper()
	ts, _, _, cl := liveTagServer(t)
	for _, tm := range []Template{structB, structA, timerT, aoiT, motorT, mixedT} {
		must(t, ts.AddTemplate(tm))
	}
	for name, id := range map[string]uint16{"MachineSummary": structB.ID, "struct1": structA.ID, "Dwell": timerT.ID,
		"Valve1": aoiT.ID, "Pump": motorT.ID, "Mix": mixedT.ID, "Label": StringTemplate().ID, "Program:Main.B": structB.ID, "Rack:I": structA.ID} {
		must(t, ts.AddStructTag(name, id))
	}
	must(t, ts.AddStructTag("Fans", motorT.ID, 2))
	must(t, ts.AddTag("Flag", cip.TypeBOOL))
	must(t, ts.AddTag("Flags", cip.TypeBOOL, 64))
	must(t, ts.AddTag("Totals", cip.TypeDINT, 3))
	must(t, ts.AddTag("Grid", cip.TypeDINT, 2, 2))
	must(t, ts.AddTag("__sys", cip.TypeDINT))
	return ts, testenv.Must(New(cl)), cl
}

func bound[T any](t *testing.T, c *Client, tag string, opts ...BindOption) *Binding[T] {
	t.Helper()
	b, err := Bind[T](ctx, c, tag, opts...)
	if err != nil {
		t.Fatalf("bind %s: %v", tag, err)
	}
	return b
}

// The octets of the manual's examples, pages 50 and 62, decode to the values
// it gives, and those values encode to the same octets.
func TestBindManualStructures(t *testing.T) {
	ts, c, _ := boundServer(t)
	rawB := unhex(t, "01000000 0000 0100 0200 0300 0400 0500 0600 0700 0800 0900 0A00 0B00 0000803F")
	rawA := unhex(t, "03000000 55000000 77000000 33332B41")
	must(t, ts.Set("MachineSummary", Value{Handle: 0x9ECD, Count: 1, Data: rawB}))
	must(t, ts.Set("struct1", Value{Handle: 0xFAC1, Count: 1, Data: rawA}))
	wantB := goB{Pilot: true, Hourly: [12]int16{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}, Rate: 1}
	wantA := goA{Limit4: true, Limit7: true, Travel: 0x55, Errors: 0x77, Wear: 10.7}
	b, a := bound[goB](t, c, "MachineSummary"), bound[goA](t, c, "struct1")
	if v, err := b.Read(ctx); err != nil || v != wantB || b.Tag() != "MachineSummary" {
		t.Fatalf("%+v %v", v, err)
	}
	if v, err := a.Read(ctx); err != nil || v != wantA {
		t.Fatalf("%+v %v", v, err)
	}
	must(t, ts.Set("MachineSummary", Value{Handle: 0x9ECD, Count: 1, Data: make([]byte, 32)}))
	must(t, ts.Set("struct1", Value{Handle: 0xFAC1, Count: 1, Data: make([]byte, 16)}))
	must(t, b.Write(ctx, wantB))
	must(t, a.Write(ctx, wantA))
	if v, _ := ts.Get("MachineSummary"); !bytes.Equal(v.Data, rawB) {
		t.Errorf("STRUCT_B % x", v.Data)
	}
	if v, _ := ts.Get("struct1"); !bytes.Equal(v.Data, rawA) {
		t.Errorf("STRUCT_A % x", v.Data)
	}
}

// Unused bits and padding go back as they were.
func TestBindWriteKeepsWhatIsNoMember(t *testing.T) {
	ts, c, _ := boundServer(t)
	must(t, ts.Set("struct1", Value{Handle: 0xFAC1, Count: 1, Data: bytes.Repeat([]byte{0xAA}, 16)}))
	must(t, bound[goA](t, c, "struct1").Write(ctx, goA{Limit4: true, Travel: 1, Errors: 2, Wear: 0}))
	if v, _ := ts.Get("struct1"); !bytes.Equal(v.Data, unhex(t, "A9AAAAAA 01000000 02AAAAAA 00000000")) {
		t.Fatalf("% x", v.Data)
	}
}

func roundTrip[T comparable](t *testing.T, c *Client, tag string, v T) {
	t.Helper()
	b := bound[T](t, c, tag)
	if err := b.Write(ctx, v); err != nil {
		t.Fatalf("%s: %v", tag, err)
	}
	if got, err := b.Read(ctx); err != nil || got != v {
		t.Fatalf("%s: %+v %v, want %+v", tag, got, err, v)
	}
}

func TestBindRoundTrips(t *testing.T) {
	_, c, _ := boundServer(t)
	m := motor{Kind: 65535, Speed: -1.5, Total: -1 << 62, Part: [2]goA{{Travel: 1, Wear: 2}, {Limit7: true, Errors: -1}}}
	m.Bits[0], m.Bits[33], m.Bits[63] = true, true, true
	roundTrip(t, c, "Pump", m)
	roundTrip(t, c, "Fans", [2]motor{m, {Speed: 3}})
	roundTrip(t, c, "Fans[1]", m)
	roundTrip(t, c, "Fans[1].Part[0]", goA{Travel: 9})
	roundTrip(t, c, "Fans[0].Part[1].wear", float32(4))
	roundTrip(t, c, "Fans[0].Total", int64(5))
	roundTrip(t, c, "Program:Main.B", goB{Rate: 2})
	roundTrip(t, c, "Count", int32(-7))
	roundTrip(t, c, "Flag", true)
	roundTrip(t, c, "Flags", [64]bool{1: true, 40: true})
	roundTrip(t, c, "Totals", [3]int32{1, 2, 3})
	roundTrip(t, c, "Label", "hello")
}

func TestBindMismatch(t *testing.T) {
	_, c, _ := boundServer(t)
	check := func(name string, err error, want error, text ...string) {
		t.Helper()
		if !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", name, err, want)
			return
		}
		for _, s := range text {
			if !strings.Contains(err.Error(), s) {
				t.Errorf("%s: %q does not say %q", name, err, s)
			}
		}
	}
	try := func(f func() error) error { t.Helper(); return f() }
	_, err := Bind[struct {
		Limit4, LIMIT4 bool
		Travel         int16
		Errors         []int8
		Wears          float32
		wear           float32
	}](ctx, c, "struct1")
	check("struct", err, ErrMismatch, "fields Limit4 and LIMIT4", "struct1.travel: Go type int16, controller type DINT",
		"struct1.errors: Go type []int8, controller type SINT", "no such member", "field wear", "struct1.limit7", "has no field for it")
	var me *MismatchError
	if !errors.As(err, &me) || me.Tag != "struct1" || len(me.Problems) < 6 {
		t.Errorf("%+v", me)
	}
	_, err = Bind[uint32](ctx, c, "Count")
	check("signedness", err, ErrMismatch, "uint32", "DINT")
	_, err = Bind[int](ctx, c, "Count")
	check("int", err, ErrMismatch)
	_, err = Bind[[2]int32](ctx, c, "Totals")
	check("length", err, ErrMismatch, "array of 3")
	_, err = Bind[int32](ctx, c, "Totals")
	check("array as one", err, ErrMismatch)
	_, err = Bind[[1]int32](ctx, c, "Count")
	check("one as array", err, ErrMismatch)
	_, err = Bind[int32](ctx, c, "struct1")
	check("struct as int", err, ErrMismatch, "STRUCT_A")
	_, err = Bind[int32](ctx, c, "Label")
	check("string as int", err, ErrMismatch, "STRING")
	_, err = Bind[int32](ctx, c, "Grid")
	check("two dimensions", err, ethernetip.ErrUnsupported)
	for _, tag := range []string{"Absent", "Program:Other.X", "Totals[3]", "Flags[0]", "Count[0]", "Count.X", "struct1.Nope", "struct1.ZZZZZZZZZZSTRUCT_A0", "Totals.X", "1bad", "Count.3"} {
		tag := tag
		if err := try(func() error { _, err := Bind[int32](ctx, c, tag); return err }); err == nil {
			t.Errorf("%s bound", tag)
		}
	}
	_, err = Bind[int32](ctx, c, "__sys")
	check("system", err, ErrAccess)
}

// What the manual does not allow as a whole is refused as a whole and read
// by member.
func TestBindByMember(t *testing.T) {
	ts, c, _ := boundServer(t)
	refused := func(tag string, err error, why string) {
		t.Helper()
		if !errors.Is(err, ErrAccess) || !strings.Contains(err.Error(), why) || !strings.Contains(err.Error(), "ByMember") {
			t.Errorf("%s: %v", tag, err)
		}
	}
	type ctlTimer struct {
		CTL        uint32
		PRE, ACC   int32
		EN, TT, DN bool
	}
	_, err := Bind[struct{ Pos int32 }](ctx, c, "Valve1")
	refused("Valve1", err, "Add-On-Defined")
	_, err = Bind[goA](ctx, c, "Rack:I")
	refused("Rack:I", err, "module")
	if b, err := Bind[struct{ Pos int32 }](ctx, c, "Valve1", ByMember()); err != nil {
		t.Error(err)
	} else if _, err := b.Read(ctx); err != nil {
		t.Error(err)
	}
	_, err = Bind[mixed](ctx, c, "Mix")
	refused("Mix", err, "contains the predefined type 0xF83")
	_, err = Bind[ctlTimer](ctx, c, "Dwell")
	refused("Dwell", err, "predefined")
	b := bound[mixed](t, c, "Mix", ByMember())
	want := mixed{Dwell: Timer{PRE: 100, ACC: 50, TT: true}, Label: "fan", N: 3}
	ws, err := b.WriteMembers(ctx, want, "dwell", "Label", "N", "Dwell.PRE")
	if err != nil || len(ws) != 7 || outcomes(ws) != strings.TrimSuffix(strings.Repeat("written,", 7), ",") {
		t.Fatalf("%s %v", outcomes(ws), err)
	}
	if v, err := b.Read(ctx); err != nil || v != want {
		t.Fatalf("%+v %v", v, err)
	}
	if v, _ := ts.Get("Mix"); v.Data[3] != 1<<6 {
		t.Fatalf("% x", v.Data[:12])
	}
	if err := b.Write(ctx, want); !errors.Is(err, ErrAccess) || OutcomeOf(err) != OutcomeNotSent {
		t.Errorf("whole write by member: %v", err)
	}
	// Only the members named are written.
	d := bound[Timer](t, c, "Dwell", ByMember())
	if ws, err := d.WriteMembers(ctx, Timer{PRE: 7, ACC: 8, DN: true}, "PRE"); err != nil || len(ws) != 1 || ws[0].Tag != "Dwell.PRE" {
		t.Fatalf("%+v %v", ws, err)
	}
	if v, err := d.Read(ctx); err != nil || v != (Timer{PRE: 7}) {
		t.Fatalf("%+v %v", v, err)
	}
	for _, names := range [][]string{nil, {"PRE", "Nope"}, {"PR"}, {""}} {
		if _, err := d.WriteMembers(ctx, Timer{}, names...); !errors.Is(err, ethernetip.ErrInvalidOption) {
			t.Errorf("%q: %v", names, err)
		}
	}
	// Elements of an array of structures, in a whole binding as well.
	f := bound[[2]motor](t, c, "Fans")
	var fans [2]motor
	fans[1].Part[0].Travel, fans[1].Speed = 5, 6
	ws, err = f.WriteMembers(ctx, fans, "[1].Part[0].Travel", "[1].Speed")
	if err != nil || len(ws) != 2 || ws[0].Tag != "Fans[1].Part[0].travel" {
		t.Fatalf("%+v %v", ws, err)
	}
	if v, err := f.Read(ctx); err != nil || v != fans {
		t.Fatalf("%+v %v", v, err)
	}
	if _, err := bound[int32](t, c, "Count").WriteMembers(ctx, 1, "X"); !errors.Is(err, ethernetip.ErrInvalidOption) {
		t.Errorf("members of a DINT: %v", err)
	}
	if _, err := b.WriteMembers(ctx, mixed{Label: strings.Repeat("x", 83)}, "Label"); !errors.Is(err, ErrType) {
		t.Errorf("long STRING: %v", err)
	}
}

// A binding writes only on a positive answer: a tag of an access that is not
// known is read, and not written unless WithoutAccessCheck says so. The
// options of the client have no part in it.
func TestBindUnknownAccess(t *testing.T) {
	ts, c, cl := boundServer(t)
	var n atomic.Int32
	ts.OnWrite(func(string) { n.Add(1) })
	refused := func(name string, b *Binding[int32]) {
		t.Helper()
		if err := b.Write(ctx, 1); !errors.Is(err, ErrAccess) || OutcomeOf(err) != OutcomeNotSent || !strings.Contains(err.Error(), "WithoutAccessCheck") {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := b.Read(ctx); err != nil {
			t.Errorf("%s: read: %v", name, err)
		}
	}
	b := bound[int32](t, c, "Count")
	b.access = externalAccess(1)
	refused("a value without a meaning", b)
	refused("a controller without the attribute", bound[int32](t, testenv.Must(New(noAccess{cl})), "Count"))
	st := bound[goA](t, testenv.Must(New(noAccess{cl})), "struct1")
	if _, err := st.WriteMembers(ctx, goA{}, "limit4"); !errors.Is(err, ErrAccess) {
		t.Errorf("members: %v", err)
	}
	if n.Load() != 0 {
		t.Fatalf("%d writes", n.Load())
	}
	if err := bound[int32](t, testenv.Must(New(noAccess{cl})), "Count", WithoutAccessCheck()).Write(ctx, 1); err != nil || n.Load() != 1 {
		t.Errorf("WithoutAccessCheck: %v, %d writes", err, n.Load())
	}
	if err := bound[int32](t, testenv.Must(New(cl)), "Count").Write(ctx, 1); err != nil || n.Load() != 2 {
		t.Errorf("a client without WithExternalAccess: %v, %d writes", err, n.Load())
	}
	// The low-level writes ask nothing, as before.
	if err := testenv.Must(New(noAccess{cl})).Write(ctx, "Count", dint(t, 1)); err != nil || n.Load() != 3 {
		t.Errorf("Client.Write: %v, %d writes", err, n.Load())
	}
}

// A read-only tag is refused before the write by a client without
// WithExternalAccess, whatever list it held, and WithoutAccessCheck does not
// override an access that is known.
func TestBindReadOnlyByDefault(t *testing.T) {
	ts, _, cl := boundServer(t)
	must(t, ts.SetAccess("Count", AccessReadOnly))
	c := testenv.Must(New(cl))
	for name, b := range map[string]*Binding[int32]{"default": bound[int32](t, c, "Count"), "known": bound[int32](t, c, "Count", WithoutAccessCheck())} {
		if err := b.Write(ctx, 1); !errors.Is(err, ErrAccess) || !strings.Contains(err.Error(), AccessReadOnly.String()) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// noAccess is a controller that refuses a tag list with attribute 10.
type noAccess struct{ client.Doer }

func (d noAccess) Do(ctx context.Context, req cip.Request) (cip.Response, error) {
	if req.Service == cip.ServiceGetInstanceAttributeList && req.Data[0] == 4 {
		return cip.Response{Status: cip.StatusAttributeNotSupported}, &ethernetip.CIPError{Status: cip.StatusAttributeNotSupported}
	}
	return d.Doer.Do(ctx, req)
}

func TestBindAccess(t *testing.T) {
	ts, c, _ := boundServer(t)
	must(t, ts.SetAccess("Count", AccessReadOnly))
	var n atomic.Int32
	ts.OnWrite(func(string) { n.Add(1) })
	b := bound[int32](t, c, "Count")
	if err := b.Write(ctx, 1); !errors.Is(err, ErrAccess) || OutcomeOf(err) != OutcomeNotSent {
		t.Errorf("read only: %v", err)
	}
	if _, err := b.Read(ctx); err != nil {
		t.Error(err)
	}
	must(t, ts.SetAccess("struct1", AccessReadOnly))
	if _, err := bound[goA](t, c, "struct1").WriteMembers(ctx, goA{}, "Travel"); !errors.Is(err, ErrAccess) {
		t.Errorf("member of read only: %v", err)
	}
	must(t, ts.SetAccess("Flag", AccessNone))
	if _, err := Bind[bool](ctx, c, "Flag"); !errors.Is(err, ethernetip.ErrInvalidOption) {
		t.Errorf("none: %v", err)
	}
	if n.Load() != 0 {
		t.Errorf("%d writes reached the server", n.Load())
	}
}

// A change ends a binding: nothing is written with what it knew, and a value
// read across it is not returned.
func TestBindChanged(t *testing.T) {
	ts, c, cl := boundServer(t)
	b := bound[goA](t, c, "struct1")
	u := bound[int32](t, testenv.Must(New(cl)), "Count", WithoutChangeCheck())
	var writes atomic.Int32
	ts.OnWrite(func(string) { writes.Add(1) })
	must(t, ts.AddTag("New", cip.TypeDINT))
	if _, err := b.Read(ctx); !errors.Is(err, ErrChanged) {
		t.Errorf("read: %v", err)
	}
	if err := b.Write(ctx, goA{}); !errors.Is(err, ErrChanged) || OutcomeOf(err) != OutcomeNotSent {
		t.Errorf("write: %v", err)
	}
	if _, err := b.WriteMembers(ctx, goA{}, "Travel"); !errors.Is(err, ErrChanged) || OutcomeOf(err) != OutcomeNotSent {
		t.Errorf("members: %v", err)
	}
	if writes.Load() != 0 {
		t.Fatalf("%d writes after a change", writes.Load())
	}
	if err := u.Write(ctx, 5); err != nil {
		t.Errorf("without the check: %v", err)
	}
	// Changed while the write was carried out: unknown, once.
	b = bound[goA](t, c, "struct1")
	writes.Store(0)
	ts.OnWrite(func(string) { _ = ts.AddTag(fmt.Sprintf("During%d", writes.Add(1)), cip.TypeDINT) })
	if err := b.Write(ctx, goA{Travel: 3}); !errors.Is(err, ErrOutcomeUnknown) || !errors.Is(err, ErrChanged) || writes.Load() != 1 {
		t.Errorf("during: %v, %d writes", err, writes.Load())
	}
	b = bound[goA](t, c, "struct1")
	writes.Store(10)
	rs, err := b.WriteMembers(ctx, goA{Travel: 3}, "Travel", "Errors")
	if !errors.Is(err, ErrOutcomeUnknown) || outcomes(rs) != "unknown,unknown" || writes.Load() != 12 {
		t.Errorf("members during: %v, %s", err, outcomes(rs))
	}
	c.Refresh()
	if _, err := b.Read(ctx); !errors.Is(err, ErrChanged) {
		t.Errorf("after Refresh: %v", err)
	}
}

// A write without an answer is sent once and reported as unknown.
func TestBindWriteLostAnswer(t *testing.T) {
	ts, srv, c, _ := liveTagServer(t)
	b := bound[int32](t, c, "Count")
	n := loseAnswers(ts, srv)
	if err := b.Write(ctx, 9); !errors.Is(err, ErrOutcomeUnknown) || OutcomeOf(err) != OutcomeUnknown || n.Load() != 1 {
		t.Fatalf("%v, written %d times", err, n.Load())
	}
}

// A controller without class 0xAC: Bind says so, and does without when told.
func TestBindWithoutChangeObject(t *testing.T) {
	_, _, cl := boundServer(t)
	d := &refusing{Client: cl, class: classChange}
	if _, err := Bind[int32](ctx, testenv.Must(New(d)), "Count"); !errors.Is(err, ErrNoChangeMark) || !strings.Contains(err.Error(), "WithoutChangeCheck") {
		t.Fatal(err)
	}
	b := bound[int32](t, testenv.Must(New(d)), "Count", WithoutChangeCheck())
	must(t, b.Write(ctx, 4))
	if v, err := b.Read(ctx); err != nil || v != 4 {
		t.Fatalf("%d %v", v, err)
	}
}

// refusing answers 0x05 for one class.
type refusing struct {
	*client.Client
	class cip.Class
}

func (r *refusing) Do(ctx context.Context, req cip.Request) (cip.Response, error) {
	if l, ok := req.Path[0].(cip.LogicalSegment); ok && l.Type == cip.LogicalClass && l.Value == uint32(r.class) {
		resp := cip.Response{Service: req.Service, Status: cip.StatusPathDestinationUnknown}
		return resp, client.ResponseError(req, resp)
	}
	return r.Client.Do(ctx, req)
}

// Templates whose octets are not one thing each are refused as a whole.
func TestBindAmbiguousLayout(t *testing.T) {
	dintAt := func(name string, off int) Member { return atom(name, cip.TypeDINT, 0, off) }
	host := atom("ZZZZZZZZZZh", cip.TypeSINT, 0, 0)
	type ab struct{ A, B int32 }
	type bits struct{ A, B bool }
	for name, c := range map[string]struct {
		members []Member
		size    uint32
		bind    func(*Client) error
		text    string
	}{
		"overlap":      {[]Member{dintAt("A", 0), dintAt("B", 2)}, 8, bindErr[ab], "overlaps"},
		"beyond":       {[]Member{dintAt("A", 0), dintAt("B", 6)}, 8, bindErr[ab], "beyond"},
		"far beyond":   {[]Member{dintAt("A", 0), dintAt("B", 1<<30)}, 8, bindErr[ab], "beyond"},
		"no host":      {[]Member{atom("A", cip.TypeBOOL, 0, 0), atom("B", cip.TypeBOOL, 1, 0)}, 4, bindErr[bits], "no hidden SINT"},
		"one bit":      {[]Member{host, atom("A", cip.TypeBOOL, 1, 0), atom("B", cip.TypeBOOL, 1, 0)}, 4, bindErr[bits], "the bit of"},
		"bit 8":        {[]Member{host, atom("A", cip.TypeBOOL, 0, 0), atom("B", cip.TypeBOOL, 8, 0)}, 4, bindErr[bits], "bit 8"},
		"hidden DINT":  {[]Member{dintAt("A", 0), dintAt("ZZZZZZZZZZx", 4), dintAt("B", 8)}, 12, bindErr[ab], "hidden member"},
		"host on DINT": {[]Member{dintAt("A", 0), host, dintAt("B", 4)}, 8, bindErr[ab], "overlaps"},
		"size 0":       {[]Member{dintAt("A", 0), dintAt("B", 4)}, 0, bindErr[ab], "0 octets"},
		"BOOL array":   {[]Member{dintAt("A", 0), {Name: "B", Type: NewAtomicType(cip.TypeBOOL, 1, 0), Info: 32, Offset: 4}}, 8, bindErr[ab], "array of BOOL"},
		"2 dimensions": {[]Member{dintAt("A", 0), {Name: "B", Type: NewAtomicType(cip.TypeDINT, 2, 0), Info: 1, Offset: 4}}, 8, bindErr[ab], "2 dimensions"},
	} {
		tm := Template{ID: 0x200, Name: "T", Handle: 0x2222, Size: c.size, Members: c.members}
		err := c.bind(templateClient(t, tm))
		if !errors.Is(err, ErrMismatch) || !strings.Contains(err.Error(), c.text) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A type that contains itself has no Go type and is not followed forever.
	self := Template{ID: 0x200, Name: "T", Handle: 1, Size: 8, Members: []Member{dintAt("A", 0), nested("B", 0x200, 0, 4)}}
	if err := bindErr[ab](templateClient(t, self)); !errors.Is(err, ErrAccess) || !strings.Contains(err.Error(), "contains itself") {
		t.Errorf("itself: %v", err)
	}
	if _, err := Bind[ab](ctx, templateClient(t, self), "X", WithoutChangeCheck(), ByMember()); !errors.Is(err, ErrMismatch) {
		t.Errorf("itself by member: %v", err)
	}
	if k, err := templateClient(t, self).kindOf(ctx, Tag{Name: "X", Type: NewStructType(0x200, 0)}); err != nil || k != KindRestricted {
		t.Errorf("itself: %v %v", k, err)
	}
}

func bindErr[T any](c *Client) error {
	_, err := Bind[T](ctx, c, "X", WithoutChangeCheck())
	return err
}

// templateClient is a client that holds a tag X of the template.
func templateClient(t *testing.T, tm Template) *Client {
	c := testenv.Must(New(&fakeDoer{t: t}))
	c.templates[tm.ID] = &tm
	c.tagLists[""] = heldTags{tags: []Tag{{Instance: 1, Name: "X", Type: NewStructType(tm.ID, 0), Access: AccessReadWrite}}, access: true}
	return c
}

// A controller that answers another type or length than its template says.
func TestBindForeignAnswer(t *testing.T) {
	c := templateClient(t, structA)
	b := bound[goA](t, c, "X", WithoutChangeCheck())
	d := c.d.(*fakeDoer)
	d.resps = []cip.Response{ok(append([]byte{0xA0, 2, 0xC1, 0xFA}, make([]byte, 12)...)...), ok(append([]byte{0xA0, 2, 1, 1}, make([]byte, 16)...)...),
		ok(0xC4, 0, 1, 0, 0, 0)}
	for range 2 {
		if _, err := b.Read(ctx); !errors.Is(err, ErrMismatch) {
			t.Errorf("%v", err)
		}
	}
	if err := b.Write(ctx, goA{}); !errors.Is(err, ErrMismatch) || OutcomeOf(err) != OutcomeNotSent {
		t.Errorf("%v", err)
	}
	d.resps = []cip.Response{{Status: cip.StatusPrivilegeViolation}}
	if err := b.Write(ctx, goA{}); OutcomeOf(err) != OutcomeNotSent {
		t.Errorf("read before the write refused: %v", err)
	}
}

func TestBrowse(t *testing.T) {
	ts, _, cl := boundServer(t)
	c := testenv.Must(New(cl, WithExternalAccess()))
	must(t, ts.SetAccess("Flag", AccessNone))
	must(t, ts.SetAccess("Count", AccessReadOnly))
	must(t, ts.AddTag("Program:Aux.Step", cip.TypeSINT))
	tags, err := c.Browse(ctx)
	must(t, err)
	got := map[string]string{}
	for _, tg := range tags {
		got[tg.Name] = tg.Kind.String()
		want := AccessReadWrite
		if tg.Name == "Count" {
			want = AccessReadOnly
		}
		if tg.Access != want {
			t.Errorf("%s: access %s", tg.Name, tg.Access)
		}
	}
	want := map[string]string{"Count": "atomic", "MachineSummary": "structure", "struct1": "structure", "Dwell": "predefined",
		"Label": "predefined", "Valve1": "restricted", "Mix": "restricted", "Pump": "structure", "Fans": "structure", "Rack:I": "module",
		"Flags": "atomic", "Totals": "atomic", "Grid": "atomic", "__sys": "system", "Program:Main": "program", "Program:Aux": "program",
		"Program:Main.B": "structure", "Program:Aux.Step": "atomic"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%v\nwant %v", got, want)
	}
	// Without WithExternalAccess the request is the one it was.
	d := &fakeDoer{t: t, resps: []cip.Response{ok()}}
	if _, err := testenv.Must(New(d)).ListTags(ctx, ""); err != nil || !bytes.Equal(d.reqs[0].Data, []byte{3, 0, 1, 0, 2, 0, 8, 0}) {
		t.Errorf("% x %v", d.reqs[0].Data, err)
	}
}

func TestKindRules(t *testing.T) {
	c := testenv.Must(New(&fakeDoer{t: t}))
	for typ, want := range map[SymbolType]TagKind{0x00C4: KindAtomic, 0x07C1: KindAtomic, 0x01C4: KindSystem, 0x0FC1: KindSystem,
		0x0000: KindSystem, 0x10C4: KindSystem, 0x80FF: KindSystem, 0x8F83: KindPredefined, 0x20C4: KindAtomic} {
		if k, err := c.kindOf(ctx, Tag{Name: "X", Type: typ}); err != nil || k != want {
			t.Errorf("0x%04X: %v %v, want %v", uint16(typ), k, err, want)
		}
	}
	for b, want := range map[uint8]ExternalAccess{0: AccessReadWrite, 1: AccessUnknown, 2: AccessReadOnly, 3: AccessNone, 4: AccessUnknown} {
		if a := externalAccess(b); a != want || want != AccessUnknown && a.wire() != b {
			t.Errorf("%d: %v", b, a)
		}
	}
	if AccessUnknown.String() != "unknown" {
		t.Error(AccessUnknown)
	}
	// A controller that fails on the way.
	fail := cip.Response{Status: cip.StatusResourceUnavailable}
	x := ok(append([]byte{1, 0, 0, 0, 1, 0, 'X', 0x23, 0x81}, make([]byte, 12)...)...)
	prog := ok(append([]byte{1, 0, 0, 0, 9, 0, 'P', 'r', 'o', 'g', 'r', 'a', 'm', ':', 'M', 0x68, 0x10}, make([]byte, 12)...)...)
	for name, resps := range map[string][]cip.Response{"list": {fail}, "template": {x, fail}, "program": {prog, fail}, "in program": {prog, x, fail}} {
		if _, err := testenv.Must(New(&fakeDoer{t: t, resps: resps})).Browse(ctx); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if _, err := Bind[int32](ctx, testenv.Must(New(&fakeDoer{t: t, resps: []cip.Response{x, fail}})), "X", WithoutChangeCheck()); err == nil {
		t.Error("bound without a template")
	}
}

// A BOOL of a wider host than a SINT (1756-PM020H, page 47: bits 0 to 31).
func TestDecodeWideHost(t *testing.T) {
	tm := Template{Name: "W", Size: 4, Members: []Member{atom("CTL", cip.TypeDWORD, 0, 0), atom("B9", cip.TypeBOOL, 9, 0), atom("B31", cip.TypeBOOL, 31, 0)}}
	f, err := tm.Decode([]byte{0, 2, 0, 0}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if on, _ := f[1].Value.Bool(0); !on {
		t.Error("bit 9")
	}
	if on, _ := f[2].Value.Bool(0); on {
		t.Error("bit 31")
	}
	tm.Members[2].Info = 32
	if _, err := tm.Decode([]byte{0, 2, 0, 0}, nil); !errors.Is(err, ErrType) {
		t.Errorf("bit 32: %v", err)
	}
}
