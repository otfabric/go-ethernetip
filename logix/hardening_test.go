// SPDX-License-Identifier: MIT

package logix

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/client"
	"github.com/otfabric/go-ethernetip/internal/testenv"
	"github.com/otfabric/go-ethernetip/server"
)

// handleProxy gives every session the handle 1, as a device does that numbers
// its sessions by the place in a table.
func handleProxy(t *testing.T, target func() string) (addr string, drop func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	var cur atomic.Pointer[net.TCPConn]
	pipe := func(dst, src net.Conn, real *atomic.Uint32, down bool) {
		defer func() { _ = dst.Close(); _ = src.Close() }()
		for {
			h := make([]byte, 24)
			if _, err := io.ReadFull(src, h); err != nil {
				return
			}
			b := make([]byte, binary.LittleEndian.Uint16(h[2:]))
			if _, err := io.ReadFull(src, b); err != nil {
				return
			}
			if s := binary.LittleEndian.Uint32(h[4:]); s != 0 {
				if down {
					real.Store(s)
					binary.LittleEndian.PutUint32(h[4:], 1)
				} else {
					binary.LittleEndian.PutUint32(h[4:], real.Load())
				}
			}
			if _, err := dst.Write(append(h, b...)); err != nil {
				return
			}
		}
	}
	go func() {
		for {
			a, err := ln.Accept()
			if err != nil {
				return
			}
			b, err := net.Dial("tcp", target())
			if err != nil {
				_ = a.Close()
				continue
			}
			cur.Store(a.(*net.TCPConn))
			real := new(atomic.Uint32)
			go pipe(b, a, real, false)
			go pipe(a, b, real, true)
		}
	}()
	return ln.Addr().String(), func() { _ = cur.Load().Close() }
}

func served(t *testing.T, ts *TagServer) string {
	t.Helper()
	srv, err := server.New(server.WithIOAddress("127.0.0.1:0"))
	must(t, err)
	ts.Attach(srv)
	must(t, srv.Listen("127.0.0.1:0"))
	done := make(chan struct{})
	go func() { _ = srv.Serve(); close(done) }()
	t.Cleanup(func() { _ = srv.Close(); <-done })
	return srv.Addr().String()
}

// A device may give the next session the handle of the last one: a binding
// of the first session is not used on the second all the same.
func TestBindingEndsWithASessionOfTheSameHandle(t *testing.T) {
	for name, opts := range map[string][]BindOption{"without change check": {WithoutChangeCheck()}, "default": nil} {
		t.Run(name, func(t *testing.T) {
			a, b := NewTagServer(), NewTagServer()
			must(t, a.AddTag("Speed", cip.TypeDINT))
			must(t, b.AddTag("Speed", cip.TypeDINT))
			addrs := []string{served(t, a), served(t, b)}
			var n atomic.Int32
			addr, drop := handleProxy(t, func() string { return addrs[min(n.Add(1)-1, 1)] })
			cl, err := client.Dial(ctx, addr, client.WithAutoReconnect())
			must(t, err)
			defer func() { _ = cl.Close() }()
			bd := bound[int32](t, testenv.Must(New(cl)), "Speed", opts...)
			drop()
			for cl.Session() != 0 {
				time.Sleep(time.Millisecond)
			}
			// Another request opens the second session: no request of the
			// binding's client sees that there was none in between.
			if _, err := cl.Identity(ctx); err != nil || cl.Session() != 1 {
				t.Fatalf("the second session: handle %d, %v", cl.Session(), err)
			}
			if err := bd.Write(ctx, 77); !errors.Is(err, ErrChanged) || OutcomeOf(err) != OutcomeNotSent {
				t.Errorf("Write = %v, want ErrChanged", err)
			}
			if v, err := b.Get("Speed"); err != nil || binary.LittleEndian.Uint32(v.Data) != 0 {
				t.Errorf("the other controller has %v, %v", v, err)
			}
		})
	}
}

// M5-3: WithoutAccessCheck and a controller that tells Read Only.
type countWrites struct {
	client.Doer
	n int
}

func (d *countWrites) Do(ctx context.Context, req cip.Request) (cip.Response, error) {
	if req.Service == cip.ServiceWriteTag {
		d.n++
	}
	return d.Doer.Do(ctx, req)
}

// WithoutAccessCheck is for a controller that does not tell the access: one
// that tells Read Only is not written to.
func TestWithoutAccessCheckAsksForTheAccess(t *testing.T) {
	ts, _, cl := boundServer(t)
	must(t, ts.SetAccess("Count", AccessReadOnly))
	d := &countWrites{Doer: cl}
	err := bound[int32](t, testenv.Must(New(d)), "Count", WithoutAccessCheck()).Write(ctx, 1)
	if !errors.Is(err, ErrAccess) || d.n != 0 {
		t.Errorf("Write = %v, %d writes sent", err, d.n)
	}
}

// A write that finds no session ends WriteTags, whatever its size.
func TestWriteTagsWithoutASession(t *testing.T) {
	for _, cause := range []error{ethernetip.ErrNotConnected, ethernetip.ErrConnectFailed, ethernetip.ErrRefused} {
		for _, n := range []int{1, 1000} {
			d := &multiDoer{fakeDoer: fakeDoer{t: t, err: cause}, mspErr: cause}
			v, err := Ints(cip.TypeDINT, make([]int64, n)...)
			must(t, err)
			r, err := testenv.Must(New(d)).WriteTags(ctx, []TagWrite{{"A", v}, {"B", v}})
			if !errors.Is(err, cause) || r[0].Outcome != OutcomeNotSent || r[1].Outcome != OutcomeNotSent {
				t.Errorf("%d elements: %v, %+v", n, err, r)
			}
			if len(d.reqs) > 1 {
				t.Errorf("%d elements: %d requests after the session was gone", n, len(d.reqs))
			}
		}
	}
	// A refusal of the controller concerns one tag.
	d := &multiDoer{answer: func(cip.Request) cip.Response { return ok() }}
	d.t = t
	d.err = &ethernetip.CIPError{Status: cip.StatusPrivilegeViolation}
	big, err := Ints(cip.TypeDINT, make([]int64, 1000)...)
	must(t, err)
	r, err := testenv.Must(New(d)).WriteTags(ctx, []TagWrite{{"A", big}, {"B", dint(t, 1)}})
	if err != nil || r[0].Outcome != OutcomeRefused || r[1].Outcome != OutcomeWritten {
		t.Errorf("refused: %v, %+v", err, r)
	}
}

// A definition that ends within its last name is not taken for one with a
// shorter name.
func TestTemplateCutShort(t *testing.T) {
	tm := structB
	def := tm.definition()
	for cut := 1; cut < 6; cut++ {
		d := &fakeDoer{t: t, resps: []cip.Response{templateAttrs(&tm), ok(def[:len(def)-cut]...)}}
		if got, err := testenv.Must(New(d)).Template(ctx, tm.ID); !errors.Is(err, ethernetip.ErrProtocol) {
			t.Errorf("%d octets short: %+v, %v", cut, got, err)
		}
	}
}

type fourInts struct{ A, B, C, D int32 }

// An array that is read and written as a whole may have more members than
// are named one by one.
func TestBindManyMembersAsAWhole(t *testing.T) {
	ts, c, _ := boundServer(t)
	var m []Member
	for i, n := range []string{"A", "B", "C", "D"} {
		m = append(m, atom(n, cip.TypeDINT, 0, 4*i))
	}
	must(t, ts.AddTemplate(Template{ID: 0x400, Name: "S", Handle: 0x4000, Size: 16, Members: m}))
	must(t, ts.AddStructTag("Big", 0x400, 17000))
	b, err := Bind[[17000]fourInts](ctx, c, "Big")
	must(t, err)
	v, err := b.Read(ctx)
	must(t, err)
	v[16999].D = 5
	must(t, b.Write(ctx, v))
	if v, err = b.Read(ctx); err != nil || v[16999].D != 5 {
		t.Errorf("read back %+v, %v", v[16999], err)
	}
	if _, err := b.WriteMembers(ctx, v, "[16999].D"); !errors.Is(err, ethernetip.ErrInvalidOption) || OutcomeOf(err) != OutcomeNotSent {
		t.Errorf("WriteMembers = %v", err)
	}
	if _, err := Bind[[17000]fourInts](ctx, c, "Big", ByMember()); !errors.Is(err, ethernetip.ErrInvalidOption) {
		t.Errorf("by member: %v", err)
	}
}

type shortMSP struct{ multiDoer }

func (s *shortMSP) MultipleService(context.Context, []cip.Request) ([]cip.Response, error) {
	return nil, nil
}

// A doer of the application's that answers too few requests is an error.
func TestTooFewAnswers(t *testing.T) {
	if _, err := testenv.Must(New(&shortMSP{})).ReadTags(ctx, []TagRead{{"A", 1}}); !errors.Is(err, ethernetip.ErrProtocol) {
		t.Errorf("ReadTags: %v", err)
	}
	r, err := testenv.Must(New(&shortMSP{})).WriteTags(ctx, []TagWrite{{"A", dint(t, 1)}})
	if !errors.Is(err, ethernetip.ErrProtocol) || r[0].Outcome != OutcomeUnknown {
		t.Errorf("WriteTags: %v, %+v", err, r)
	}
}
