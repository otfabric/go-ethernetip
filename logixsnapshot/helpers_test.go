// SPDX-License-Identifier: MIT

package logixsnapshot

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/client"
	"github.com/otfabric/go-ethernetip/l5x"
	"github.com/otfabric/go-ethernetip/logix"
	"github.com/otfabric/go-ethernetip/server"
)

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// compared is the report on two snapshots that are in order.
func compared(t testing.TB, before, after *Snapshot) *Report {
	t.Helper()
	r, err := Compare(before, after)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func atom(name string, typ cip.DataType, n, off int) logix.Member {
	dims := 0
	if n > 0 && typ != cip.TypeBOOL {
		dims = 1
	}
	return logix.Member{Name: name, Type: logix.NewAtomicType(typ, dims, 0), Info: uint16(n), Offset: uint32(off)}
}

func nested(name string, id uint16, n, off int) logix.Member {
	return logix.Member{Name: name, Type: logix.NewStructType(id, min(n, 1)), Info: uint16(n), Offset: uint32(off)}
}

const (
	idPoint = 0x200 + iota
	idShape
	idNamed
	idWide
)

// The structures of the test controller. The layouts are of this test.
func templates() []logix.Template {
	return []logix.Template{
		{ID: idPoint, Name: "Point", Handle: 0x2000, Size: 16, Members: []logix.Member{
			atom("X", cip.TypeLINT, 0, 0), atom("ZZZZZZZZZZPoint1", cip.TypeSINT, 0, 8), atom("On", cip.TypeBOOL, 0, 8), atom("Off", cip.TypeBOOL, 5, 8), atom("Y", cip.TypeREAL, 0, 12),
		}},
		// Two bits of a host, two points, words of BOOLs: nothing the manual forbids.
		{ID: idShape, Name: "Shape", Handle: 0x2010, Size: 56, Members: []logix.Member{
			nested("Points", idPoint, 2, 0), nested("Centre", idPoint, 0, 32), atom("Flags", cip.TypeDWORD, 1, 48), atom("Count", cip.TypeINT, 2, 52),
		}},
		// A STRING in it: only member by member (1756-PM020H, page 43).
		{ID: idNamed, Name: "Named", Handle: 0x2020, Size: 104, Members: []logix.Member{
			nested("Name", logix.StringTemplate().ID, 0, 0), nested("At", idPoint, 0, 88),
		}},
	}
}

type fixture struct {
	ts  *logix.TagServer
	c   *client.Client
	ctx context.Context
}

// reads are the services that a snapshot needs. The client of the tests sends
// no other: a write would fail before it is sent.
var reads = []cip.Service{
	cip.ServiceReadTag, cip.ServiceReadTagFragmented, cip.ServiceGetInstanceAttributeList, cip.ServiceGetAttributeList,
	cip.ServiceGetAttributesAll, cip.ServiceMultipleServicePacket,
}

func attach(t testing.TB, attach func(*server.Server), opts ...server.Option) (context.Context, *client.Client) {
	t.Helper()
	srv, err := server.New(append([]server.Option{server.WithIOAddress("127.0.0.1:0")}, opts...)...)
	must(t, err)
	attach(srv)
	must(t, srv.Listen("127.0.0.1:0"))
	done := make(chan struct{})
	go func() { _ = srv.Serve(); close(done) }()
	t.Cleanup(func() { _ = srv.Close(); <-done })
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	c, err := client.Dial(ctx, srv.Addr().String(), client.WithAllowedServices(reads...))
	must(t, err)
	t.Cleanup(func() { _ = c.Close() })
	return ctx, c
}

func serve(t testing.TB) *fixture {
	t.Helper()
	f := &fixture{ts: logix.NewTagServer()}
	for _, x := range templates() {
		must(t, f.ts.AddTemplate(x))
	}
	for name, typ := range atoms {
		must(t, f.ts.AddTag("A_"+name, typ))
	}
	must(t, f.ts.AddTag("Bits", cip.TypeBOOL, 64))
	must(t, f.ts.AddTag("Grid", cip.TypeINT, 2, 3))
	must(t, f.ts.AddTag("Program:Main.Step", cip.TypeDINT))
	must(t, f.ts.AddTag("Hidden", cip.TypeDINT))
	must(t, f.ts.SetAccess("Hidden", logix.AccessNone))
	must(t, f.ts.AddTag("Fixed", cip.TypeDINT))
	must(t, f.ts.SetAccess("Fixed", logix.AccessReadOnly))
	must(t, f.ts.AddTag("Clock", cip.TypeLTIME))
	must(t, f.ts.AddStructTag("Text", logix.StringTemplate().ID))
	must(t, f.ts.AddStructTag("Shape1", idShape))
	must(t, f.ts.AddStructTag("Shapes", idShape, 2, 2))
	must(t, f.ts.AddStructTag("Named1", idNamed))
	f.ctx, f.c = attach(t, f.ts.Attach)
	return f
}

func (f *fixture) set(t testing.TB, name string, v logix.Value, err error) {
	t.Helper()
	must(t, err)
	must(t, f.ts.Set(name, v))
}

func (f *fixture) take(t testing.TB, tags ...string) *Snapshot {
	t.Helper()
	s, err := Take(f.ctx, f.c, Options{Tags: tags})
	must(t, err)
	return s
}

func (f *fixture) one(t testing.TB, tag string) *Tag {
	t.Helper()
	return &f.take(t, tag).Tags[0]
}

// file returns the file of s, after it was read back as the same snapshot.
func file(t testing.TB, s *Snapshot) []byte {
	t.Helper()
	var b bytes.Buffer
	must(t, s.Write(&b))
	again, err := Parse(bytes.NewReader(b.Bytes()))
	must(t, err)
	var b2 bytes.Buffer
	must(t, again.Write(&b2))
	if !bytes.Equal(b.Bytes(), b2.Bytes()) {
		t.Fatalf("another file after reading it:\n%s\n%s", b.Bytes(), b2.Bytes())
	}
	if r := compared(t, s, again); r.Outcome != OutcomeEqual && r.Outcome != OutcomeIndeterminate || r.Values == ValuesChanged || r.Schema == SchemaIncompatible {
		t.Fatalf("other than what was read back: %+v", r)
	}
	return b.Bytes()
}

// at sets every time to the same one, so that files can be compared.
func at(s *Snapshot, when time.Time) *Snapshot {
	s.Started, s.Finished = when, when
	for i := range s.Tags {
		s.Tags[i].From, s.Tags[i].To = when, when
	}
	return s
}

func project(t testing.TB, path string) *l5x.Project {
	t.Helper()
	f, err := os.Open(path)
	must(t, err)
	defer func() { _ = f.Close() }()
	p, err := l5x.Parse(f)
	must(t, err)
	return p
}

// doer changes what a client answers.
type doer struct {
	client.Doer
	do func(ctx context.Context, req cip.Request) (resp cip.Response, err error, done bool)
	// several is given each request of a packet with its answer.
	several func(tag string, resp *cip.Response)
	// packet, when it is set, is the outcome of each packet.
	packet error
}

func (d doer) Do(ctx context.Context, req cip.Request) (cip.Response, error) {
	if resp, err, done := d.do(ctx, req); done {
		return resp, err
	}
	return d.Doer.Do(ctx, req)
}

func (d doer) MultipleService(ctx context.Context, reqs []cip.Request) ([]cip.Response, error) {
	if d.packet != nil {
		return nil, d.packet
	}
	out, err := d.Doer.(*client.Client).MultipleService(ctx, reqs)
	for i := range out {
		if d.several != nil {
			d.several(tagName(reqs[i].Path), &out[i])
		}
	}
	return out, err
}

// tagName writes a path as the name of a tag.
func tagName(p cip.Path) string {
	s := ""
	for _, x := range p {
		switch x := x.(type) {
		case cip.SymbolSegment:
			s += "." + x.Name
		case cip.LogicalSegment:
			s += fmt.Sprintf("[%d]", x.Value)
		}
	}
	return strings.TrimPrefix(s, ".")
}

func nothing(context.Context, cip.Request) (r cip.Response, err error, done bool) { return }

func refuse(st cip.GeneralStatus, ext ...uint16) (cip.Response, error) {
	return cip.Response{Status: st, Extended: ext}, &ethernetip.CIPError{Status: st, Extended: ext}
}

func to(req cip.Request, class cip.Class) bool {
	if len(req.Path) == 0 {
		return false
	}
	s, ok := req.Path[0].(cip.LogicalSegment)
	return ok && s == cip.ClassSegment(class)
}

func diffs(r *TagReport) []string {
	var out []string
	for _, d := range r.Differences {
		out = append(out, d.Code+" "+d.Path+" "+d.Before+" > "+d.After)
	}
	return out
}

func wantDiffs(t *testing.T, r *TagReport, want ...string) {
	t.Helper()
	if got := diffs(r); !slices.Equal(got, want) {
		t.Errorf("%s: %q, want %q", r.Name, got, want)
	}
}
