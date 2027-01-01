// SPDX-License-Identifier: MIT

package logix

import (
	"context"
	"errors"
	"fmt"
	"testing"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/client"
	"github.com/otfabric/go-ethernetip/internal/testenv"
)

// hooked is a client whose requests go through before, which may run
// something or fail the request: then nothing is sent.
type hooked struct {
	*client.Client
	before func(cip.Service) error
}

func (h *hooked) Do(ctx context.Context, req cip.Request) (cip.Response, error) {
	if err := h.before(req.Service); err != nil {
		return cip.Response{}, err
	}
	return h.Client.Do(ctx, req)
}

func (h *hooked) MultipleService(ctx context.Context, reqs []cip.Request) ([]cip.Response, error) {
	if err := h.before(cip.ServiceMultipleServicePacket); err != nil {
		return nil, err
	}
	return h.Client.MultipleService(ctx, reqs)
}

// A write of a binding that the controller refuses is an error, with the
// outcome that goes with it, and the tag is as it was.
func TestBindWriteRefused(t *testing.T) {
	ts, c, _ := boundServer(t)
	must(t, ts.AddTag("Long", cip.TypeDINT, 1000))
	n, st, long := bound[int32](t, c, "Count"), bound[goA](t, c, "struct1"), bound[[1000]int32](t, c, "Long")
	must(t, n.Write(ctx, 5))
	must(t, st.Write(ctx, goA{Travel: 5}))
	ts.CheckWrite(func(context.Context, string, Value) cip.GeneralStatus { return cip.StatusPrivilegeViolation })
	var arr [1000]int32
	arr[999] = 7
	for name, err := range map[string]error{"atomic": n.Write(ctx, 6), "structure": st.Write(ctx, goA{Travel: 6}), "fragmented": long.Write(ctx, arr)} {
		if s, ok := ethernetip.StatusOf(err); !ok || s != cip.StatusPrivilegeViolation || OutcomeOf(err) != OutcomeRefused {
			t.Errorf("%s: %v, %v; want refused with 0x0F", name, err, OutcomeOf(err))
		}
	}
	rs, err := st.WriteMembers(ctx, goA{Travel: 6}, "Travel", "Errors")
	if err != nil || outcomes(rs) != "refused,refused" {
		t.Errorf("members: %s, %v", outcomes(rs), err)
	}
	ts.CheckWrite(nil)
	if v, err := n.Read(ctx); err != nil || v != 5 {
		t.Errorf("atomic after the refusal: %v, %v", v, err)
	}
	if v, err := st.Read(ctx); err != nil || v.Travel != 5 {
		t.Errorf("structure after the refusal: %+v, %v", v, err)
	}
	if v, err := long.Read(ctx); err != nil || v[999] != 0 {
		t.Errorf("array after the refusal: %v, %v", v[999], err)
	}
}

// A binding's fragmented write that ends between two fragments is unknown,
// and no fragment is sent again.
func TestBindWriteEndsBetweenFragments(t *testing.T) {
	ts, _, cl := boundServer(t)
	must(t, ts.AddTag("Long", cip.TypeDINT, 1000))
	for name, cause := range map[string]error{"no answer": ethernetip.ErrTimeout, "session": ethernetip.ErrConnectionLost, "no session": ethernetip.ErrNotConnected} {
		n := 0
		d := &hooked{Client: cl, before: func(s cip.Service) error {
			if s == cip.ServiceWriteTagFragmented {
				if n++; n == 3 {
					return cause
				}
			}
			return nil
		}}
		err := bound[[1000]int32](t, testenv.Must(New(d)), "Long").Write(ctx, [1000]int32{1})
		if !errors.Is(err, ErrOutcomeUnknown) || !errors.Is(err, cause) || OutcomeOf(err) != OutcomeUnknown || n != 3 {
			t.Errorf("%s: %v after %d fragments", name, err, n)
		}
	}
}

// WriteMembers reports an exchange that failed, also when the controller did
// not change: the members of the packets before it are written, those of it
// unknown, those after it not sent, and nothing is sent again.
func TestWriteMembersPacketLost(t *testing.T) {
	ts, _, cl := boundServer(t)
	packets := 0
	d := &hooked{Client: cl, before: func(s cip.Service) error {
		if s == cip.ServiceMultipleServicePacket {
			if packets++; packets == 2 {
				return ethernetip.ErrTimeout
			}
		}
		return nil
	}}
	b := bound[goA](t, testenv.Must(New(d, WithMaxData(64))), "struct1")
	written := 0
	ts.OnWrite(func(string) { written++ })
	rs, err := b.WriteMembers(ctx, goA{Limit4: true, Limit7: true, Travel: 1, Errors: 2, Wear: 3}, "limit4", "limit7", "Travel", "Errors", "Wear")
	if !errors.Is(err, ethernetip.ErrTimeout) || packets != 2 {
		t.Fatalf("%v after %d packets", err, packets)
	}
	var got [4]int
	last := OutcomeWritten
	for _, r := range rs {
		got[r.Outcome]++
		if (r.Err == nil) != (r.Outcome == OutcomeWritten) {
			t.Errorf("%+v", r)
		}
		if order := map[Outcome]int{OutcomeWritten: 0, OutcomeUnknown: 1, OutcomeNotSent: 2}; order[r.Outcome] < order[last] {
			t.Errorf("%s: %v after %v", r.Tag, r.Outcome, last)
		}
		last = r.Outcome
	}
	if got[OutcomeWritten] == 0 || got[OutcomeUnknown] == 0 || got[OutcomeNotSent] == 0 || got[OutcomeWritten] != written {
		t.Errorf("%s, %d members written", outcomes(rs), written)
	}
}

// What a binding ByMember reads is not returned when the controller changed
// meanwhile, when a packet had no answer, or when one member has an error.
func TestBindByMemberReadFails(t *testing.T) {
	ts, _, cl := boundServer(t)
	var fail func() error
	d := &hooked{Client: cl, before: func(s cip.Service) error {
		if s == cip.ServiceMultipleServicePacket && fail != nil {
			return fail()
		}
		return nil
	}}
	c := testenv.Must(New(d))
	b := bound[goA](t, c, "struct1", ByMember())
	must(t, ts.Set("struct1", Value{Handle: structA.Handle, Count: 1, Data: unhex(t, "03000000 55000000 77000000 33332B41")}))
	if v, err := b.Read(ctx); err != nil || v.Travel != 0x55 {
		t.Fatalf("%+v, %v", v, err)
	}
	fail = func() error { return ethernetip.ErrTimeout }
	if v, err := b.Read(ctx); !errors.Is(err, ethernetip.ErrTimeout) || v != (goA{}) {
		t.Errorf("no answer: %+v, %v", v, err)
	}
	fail = nil
	member := 0
	ts.CheckRead(func(string) cip.GeneralStatus {
		if member++; member == 3 {
			return cip.StatusPrivilegeViolation
		}
		return cip.StatusSuccess
	})
	v, err := b.Read(ctx)
	if s, _ := ethernetip.StatusOf(err); s != cip.StatusPrivilegeViolation || v != (goA{}) {
		t.Errorf("one member refused: %+v, %v", v, err)
	}
	ts.CheckRead(nil)
	n := 0
	fail = func() error { n++; return ts.AddTag(fmt.Sprintf("During%d", n), cip.TypeDINT) }
	if v, err := b.Read(ctx); !errors.Is(err, ErrChanged) || v != (goA{}) {
		t.Errorf("changed during the read: %+v, %v", v, err)
	}
}

// A controller that changes while Bind reads its tags and templates gets no
// binding.
func TestBindAcrossAChange(t *testing.T) {
	_, _, cl := boundServer(t)
	var c *Client
	n := 0
	d := &hooked{Client: cl, before: func(s cip.Service) error {
		if s == cip.ServiceReadTemplate {
			n++
			c.Refresh() // as another goroutine's CheckChanges does on a change
		}
		return nil
	}}
	c = testenv.Must(New(d))
	if _, err := Bind[goA](ctx, c, "struct1"); !errors.Is(err, ErrChanged) || n == 0 {
		t.Errorf("Bind = %v with %d templates read", err, n)
	}
}

// The fragments of a structure have its handle: one of another structure is
// not appended.
func TestReadFragmentOfAnotherStructure(t *testing.T) {
	for name, second := range map[string]cip.Response{"last": ok(0xA0, 2, 0x35, 0x12, 9, 9), "partial": partial(0xA0, 2, 0x35, 0x12, 9, 9)} {
		d := &fakeDoer{t: t, resps: []cip.Response{partial(0xA0, 2, 0x34, 0x12, 1, 2, 3, 4), second}}
		if v, err := testenv.Must(New(d)).Read(ctx, "S", 1); !errors.Is(err, ethernetip.ErrProtocol) || v.Data != nil {
			t.Errorf("%s: %+v, %v", name, v, err)
		}
	}
}

// A template attribute that the controller answers with an error is not taken
// for a value.
func TestTemplateAttributeError(t *testing.T) {
	good := templateAttrs(&structA)
	for i, off := 0, 2; i < 4; i++ {
		id := uint16(good.Data[off])
		bad := good
		bad.Data = append([]byte(nil), good.Data...)
		bad.Data[off+2] = byte(cip.StatusAttributeNotSupported)
		d := &fakeDoer{t: t, resps: []cip.Response{bad}}
		if tm, err := testenv.Must(New(d)).Template(ctx, structA.ID); !errors.Is(err, ethernetip.ErrProtocol) || len(d.reqs) != 1 {
			t.Errorf("attribute %d: %+v, %v after %d requests", id, tm, err, len(d.reqs))
		}
		off += 6
		if id == 4 || id == 5 {
			off += 2
		}
	}
}
