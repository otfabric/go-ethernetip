// SPDX-License-Identifier: MIT

package logix_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/client"
	"github.com/otfabric/go-ethernetip/internal/capture"
	"github.com/otfabric/go-ethernetip/logix"
	"github.com/otfabric/go-ethernetip/server"
)

// The tests of this file read recordings that no terms allow to be
// committed (testdata/captures/README.md, "Not committed"): they run when
// ETHERNETIP_LOCAL_CAPTURES names a directory with them.
func localRecording(t *testing.T, id string) capture.Recording {
	t.Helper()
	r, ok := capture.Get(recordings(t), id)
	if !ok {
		t.Skipf("%s is not committed: set %s to a directory that holds it", id, capture.LocalEnv)
	}
	return r
}

// message is a recorded request with its response, taken out of the
// Unconnected_Send or Multiple Service Packet that carried it.
type message struct {
	conv      int    // the conversation it belongs to
	conn      uint32 // the CIP connection, 0 when unconnected
	route     string // of the Unconnected_Send that carried it
	frame     int
	req, resp []byte
	q         cip.Request
	a         cip.Response
}

func messages(r capture.Recording) []message {
	var out []message
	var add func(at message, req, resp []byte)
	add = func(at message, req, resp []byte) {
		q, err1 := cip.DecodeRequest(req)
		a, err2 := cip.DecodeResponse(resp)
		if err1 != nil || err2 != nil {
			return
		}
		switch q.Service {
		case cip.ServiceUnconnectedSend:
			if u, err := cip.DecodeUnconnectedSend(q.Data); err == nil && a.Service == u.Request.Service {
				b, _ := u.Request.Encode()
				at.route = u.Route.String()
				add(at, b, resp)
				return
			}
		case cip.ServiceMultipleServicePacket:
			qs, _ := cip.SplitMultiple(q.Data)
			as, _ := cip.SplitMultiple(a.Data)
			for i := range min(len(qs), len(as)) {
				add(at, qs[i], as[i])
			}
			return
		default: // a request of its own
		}
		at.req, at.resp, at.q, at.a = req, resp, q, a
		out = append(out, at)
	}
	for i, c := range r.Conversations {
		if c.Transport != capture.TCP {
			continue
		}
		ex, _ := capture.Exchanges(c)
		for _, e := range ex {
			if e.Reply == nil {
				continue
			}
			q, err1 := capture.ParseExplicit(e.Request.Data)
			a, err2 := capture.ParseExplicit(e.Reply.Data)
			if err1 == nil && err2 == nil {
				add(message{conv: i, conn: q.ConnID, frame: e.Request.Frame}, q.CIP, a.CIP)
			}
		}
	}
	return out
}

// symbol is an entry of a recorded tag list, read here without package
// logix: the instance, then attributes 2, 7, 8 and 1 as asked for.
type symbol struct {
	instance uint32
	typ      uint16
	size     uint16 // attribute 7
	dims     [3]uint32
	name     string
}

func symbols(t *testing.T, b []byte) []symbol {
	t.Helper()
	var out []symbol
	for len(b) > 0 {
		if len(b) < 22 || len(b) < 22+int(binary.LittleEndian.Uint16(b[20:])) {
			t.Fatalf("tag list ends in % x", b)
		}
		n := 22 + int(binary.LittleEndian.Uint16(b[20:]))
		s := symbol{instance: binary.LittleEndian.Uint32(b), typ: binary.LittleEndian.Uint16(b[4:]), size: binary.LittleEndian.Uint16(b[6:]), name: string(b[22:n])}
		for i := range s.dims {
			s.dims[i] = binary.LittleEndian.Uint32(b[8+4*i:])
		}
		out, b = append(out, s), b[n:]
	}
	return out
}

// attributes are the recorded attributes of a Template instance.
type attributes struct {
	handle, members uint16
	words, size     uint32
}

// controller answers the Logix client with recorded values. The recorded
// originator asked for other attributes, or in another order, than the
// client: the tag list and the template's attributes are put together from
// the recorded values. A definition is answered only to the request that was
// recorded, octet for octet.
type controller struct {
	replay
	lists     map[string][]symbol // by program, "" for the controller
	templates map[uint32]attributes
}

func newController(t *testing.T) *controller {
	return &controller{replay: replay{t: t, answers: map[string][]byte{}}, lists: map[string][]symbol{}, templates: map[uint32]attributes{}}
}

// merge returns the attributes of a and b, of which each may have some, and
// false when they disagree.
func merge(a, b attributes) (attributes, bool) {
	if a.handle == 0 {
		a.handle = b.handle
	}
	if a.members == 0 {
		a.members = b.members
	}
	if a.words == 0 {
		a.words = b.words
	}
	if a.size == 0 {
		a.size = b.size
	}
	return a, (b.handle == 0 || a.handle == b.handle) && (b.members == 0 || a.members == b.members) &&
		(b.words == 0 || a.words == b.words) && (b.size == 0 || a.size == b.size)
}

// setTemplate, setList and record keep a recorded value. One that is
// recorded again must be the same.
func (c *controller) setTemplate(frame int, id uint32, a attributes) {
	c.t.Helper()
	m, ok := merge(c.templates[id], a)
	if !ok {
		c.t.Fatalf("frame %d: template %#x has %+v, before %+v", frame, id, a, c.templates[id])
	}
	c.templates[id] = m
}

func (c *controller) setList(frame int, program string, ss []symbol) {
	c.t.Helper()
	if old, ok := c.lists[program]; ok && !slices.Equal(old, ss) {
		c.t.Fatalf("frame %d: another tag list of %q", frame, program)
	}
	c.lists[program] = ss
}

func (c *controller) record(frame int, req, resp []byte) {
	c.t.Helper()
	if old, ok := c.answers[string(req)]; ok && !bytes.Equal(old, resp) {
		c.t.Fatalf("frame %d: another answer to % x", frame, req)
	}
	c.add(req, resp)
}

func (c *controller) Do(ctx context.Context, req cip.Request) (cip.Response, error) {
	resp := cip.Response{Service: req.Service}
	switch req.Service {
	case cip.ServiceGetInstanceAttributeList:
		if want := []byte{3, 0, 1, 0, 2, 0, 8, 0}; !bytes.Equal(req.Data, want) {
			return resp, fmt.Errorf("tag list with attributes % x", req.Data)
		}
		program := ""
		if s, ok := req.Path[0].(cip.SymbolSegment); ok {
			program = s.Name
		}
		for _, s := range c.lists[program] {
			resp.Data = cip.AppendUint32(resp.Data, s.instance)
			resp.Data = append(cip.AppendUint16(resp.Data, uint16(len(s.name))), s.name...)
			resp.Data = cip.AppendUint16(resp.Data, s.typ)
			for _, d := range s.dims {
				resp.Data = cip.AppendUint32(resp.Data, d)
			}
		}
		return resp, nil
	case cip.ServiceGetAttributeList:
		a, ok := c.templates[req.Path[1].(cip.LogicalSegment).Value]
		if !ok {
			return resp, fmt.Errorf("no recorded attributes of %s", req.Path)
		}
		resp.Data = cip.AppendUint32(cip.AppendUint16(cip.AppendUint16(cip.AppendUint16(nil, 4), 4), 0), a.words)
		resp.Data = cip.AppendUint32(cip.AppendUint16(cip.AppendUint16(resp.Data, 5), 0), a.size)
		resp.Data = cip.AppendUint16(cip.AppendUint16(cip.AppendUint16(resp.Data, 2), 0), a.members)
		resp.Data = cip.AppendUint16(cip.AppendUint16(cip.AppendUint16(resp.Data, 1), 0), a.handle)
		return resp, nil
	default:
		return c.replay.Do(ctx, req)
	}
}

// discovery returns the recorded discovery of a Logix controller, which is
// one conversation with one target.
func discovery(t *testing.T, r capture.Recording) *controller {
	t.Helper()
	c := newController(t)
	conv := -1
	for _, m := range messages(r) {
		if conv < 0 {
			conv = m.conv
		}
		if m.conv != conv {
			t.Fatalf("frame %d: a second conversation", m.frame)
		}
		switch {
		case m.q.Service == cip.ServiceGetInstanceAttributeList:
			if !m.a.OK() || !bytes.Equal(m.q.Data, []byte{4, 0, 2, 0, 7, 0, 8, 0, 1, 0}) {
				t.Fatalf("frame %d: tag list % x, status %v", m.frame, m.q.Data, m.a.Status)
			}
			program := ""
			if s, ok := m.q.Path[0].(cip.SymbolSegment); ok {
				program = s.Name
			}
			c.setList(m.frame, program, symbols(t, m.a.Data))
		case len(m.q.Path) == 2 && m.q.Path[0].(cip.LogicalSegment).Value == uint32(cip.ClassTemplate):
			id := m.q.Path[1].(cip.LogicalSegment).Value
			if m.q.Service == cip.ServiceReadTemplate {
				c.record(m.frame, m.req, m.resp)
				continue
			}
			// Get_Attributes_All: handle, members, (not used here), words, size.
			d := m.a.Data
			if m.q.Service != cip.ServiceGetAttributesAll || len(d) != 16 {
				t.Fatalf("frame %d: % x", m.frame, m.req)
			}
			c.setTemplate(m.frame, id, attributes{
				handle: binary.LittleEndian.Uint16(d), members: binary.LittleEndian.Uint16(d[2:]),
				words: binary.LittleEndian.Uint32(d[6:]), size: binary.LittleEndian.Uint32(d[10:]),
			})
		}
	}
	return c
}

// checkTemplate checks that the members of a template lie inside it and do
// not overlap (the BOOLs of a host share it), and returns the octets a
// value of it takes. nested returns the size of a nested template.
func checkTemplate(t *testing.T, tm *logix.Template, nested func(uint16) uint32) {
	t.Helper()
	end := uint32(0)
	for _, m := range tm.Members {
		n := uint32(0)
		switch {
		case m.Type.IsStruct():
			n = nested(m.Type.Template())
		case m.Type.Atomic() == cip.TypeBOOL:
			if m.Info > 31 || m.Offset >= tm.Size {
				t.Errorf("%s.%s: %+v in %d octets", tm.Name, m.Name, m, tm.Size)
			}
			continue // a bit of a host
		default:
			n = uint32(m.Type.Atomic().Size())
		}
		if m.Type.Dims() > 0 {
			n *= uint32(m.Info)
		}
		if n == 0 || m.Offset < end || m.Offset+n > tm.Size {
			t.Errorf("%s.%s: %+v, %d octets after %d in %d", tm.Name, m.Name, m, n, end, tm.Size)
		}
		end = m.Offset + n
	}
}

// ListTags, Browse and Template against the tag lists and templates a
// controller gave another client. What the client returns is compared with
// an independent reading of the recorded octets.
func TestLocalCaptureDiscovery(t *testing.T) {
	ctx := context.Background()
	for _, id := range []string{"logix-discovery", "logix-discovery-write"} {
		t.Run(id, func(t *testing.T) {
			c := discovery(t, localRecording(t, id))
			if len(c.lists[""]) != 14 || len(c.lists["Program:MainProgram"]) != 8 || len(c.templates) != 4 {
				t.Fatalf("%d and %d tags, %d templates", len(c.lists[""]), len(c.lists["Program:MainProgram"]), len(c.templates))
			}
			cl := logix.NewClient(c)
			tags, err := cl.Browse(ctx)
			if err != nil {
				t.Fatal(err)
			}
			size := func(id uint16) uint32 { return c.templates[uint32(id)].size }
			var want []logix.BrowsedTag
			for _, program := range []string{"", "Program:MainProgram"} {
				for _, s := range c.lists[program] {
					// Attribute 7: the octets of one element.
					octets := map[uint16]uint32{0xC1: 1, 0xC4: 4}[s.typ&0xFF]
					kind := logix.KindAtomic
					switch {
					case strings.HasPrefix(s.name, "Program:"):
						kind = logix.KindProgram
					case s.typ&0x1000 != 0:
						kind, octets = logix.KindSystem, 0
					case s.typ&0x8000 != 0:
						kind, octets = logix.KindModule, size(s.typ&0x0FFF)
					}
					if uint32(s.size) != octets {
						t.Errorf("%s, type %#x: attribute 7 is %d, want %d", s.name, s.typ, s.size, octets)
					}
					name := s.name
					if program != "" {
						name = program + "." + name
					}
					want = append(want, logix.BrowsedTag{Tag: logix.Tag{Instance: s.instance, Name: name, Type: logix.SymbolType(s.typ), Dims: s.dims}, Kind: kind})
				}
			}
			if !slices.Equal(tags, want) {
				t.Errorf("Browse:\n%+v\nrecorded:\n%+v", tags, want)
			}
			for id, a := range c.templates {
				tm, err := cl.Template(ctx, uint16(id))
				if err != nil {
					t.Fatalf("template %#x: %v", id, err)
				}
				// The recorded name has a suffix: "AB:1769_DI16:I:0;iCACA".
				if tm.Handle != a.handle || tm.Size != a.size || len(tm.Members) != int(a.members) || !strings.HasPrefix(tm.Name, "AB:1769_D") || strings.Contains(tm.Name, ";") {
					t.Errorf("template %#x: %+v, attributes %+v", id, tm, a)
				}
				checkTemplate(t, tm, size)
				if fs, err := tm.Decode(make([]byte, a.size), nil); err != nil || len(fs) == 0 {
					t.Errorf("%s: value decodes to %+v, %v", tm.Name, fs, err)
				}
			}
			// A module-defined type may name a bit of a visible member.
			tm, _ := cl.Template(ctx, 0xD30)
			if m := tm.Members[3:5]; m[0].Name != "Config" || m[0].Hidden() || m[0].Type.Atomic() != cip.TypeINT || m[1].Type.Atomic() != cip.TypeBOOL || m[0].Offset != m[1].Offset {
				t.Errorf("%+v", m)
			}
		})
	}
}

// download is the scope of a template number: one download of a project to
// one controller. A number means another type in another controller, and may
// in the next download.
type download struct {
	conv  int    // the TCP connection, which has one target
	conn  uint32 // the CIP connection, whose path names the controller
	epoch int    // a template created again starts the next download
}

// downloads returns the templates that a recording writes, per download.
// What is written twice in one download must be the same.
func downloads(t *testing.T, ms []message) map[download]*controller {
	t.Helper()
	out := map[download]*controller{}
	epochs := map[download]int{} // by conv and conn
	created := map[download]map[uint32]bool{}
	for _, m := range ms {
		if len(m.q.Path) != 2 || m.q.Path[0].(cip.LogicalSegment).Value != uint32(cip.ClassTemplate) || !m.a.OK() {
			continue
		}
		stream := download{conv: m.conv, conn: m.conn}
		id, d := m.q.Path[1].(cip.LogicalSegment).Value, m.q.Data
		create := m.q.Service == cip.ServiceCreate && len(d) == 8         // attribute 4, the words of the definition
		set := m.q.Service == cip.ServiceSetAttributeList && len(d) == 23 // attributes 1, 2, 5, 6 and 8
		write := m.q.Service == 0x4D && len(d) > 6                        // Write Template: offset, octets, definition
		if !create && !set && !write {
			continue
		}
		key := stream
		key.epoch = epochs[stream]
		if create && created[key][id] {
			epochs[stream]++
			key.epoch++
		}
		c := out[key]
		if c == nil {
			c = newController(t)
			out[key], created[key] = c, map[uint32]bool{}
		}
		switch {
		case create:
			created[key][id] = true
			c.setTemplate(m.frame, id, attributes{words: binary.LittleEndian.Uint32(d[4:])})
		case !created[key][id]:
			t.Fatalf("frame %d: template %#x is not created in its download", m.frame, id)
		case set:
			c.setTemplate(m.frame, id, attributes{handle: binary.LittleEndian.Uint16(d[4:]), members: binary.LittleEndian.Uint16(d[8:]), size: binary.LittleEndian.Uint32(d[12:])})
		default:
			q, _ := cip.Request{Service: cip.ServiceReadTemplate, Path: cip.ObjectPath(cip.ClassTemplate, id), Data: d[:6]}.Encode()
			p, _ := cip.Response{Service: cip.ServiceReadTemplate, Data: d[6:]}.Encode()
			c.record(m.frame, q, p)
		}
	}
	return out
}

// The templates RSLogix 5000 writes to the 1756-L61 (firmware 16.20) in one
// project download, read back through the client: user-defined types with
// nested types, arrays and an array of BOOL, and types of 1756-MODULE. The
// answers are derived from the requests that write them: no recorded
// controller was asked for these templates.
func TestLocalCaptureDownloadedTemplates(t *testing.T) {
	ms := messages(localRecording(t, "malcolm-enip"))
	ds := downloads(t, ms)
	if len(ds) != 1 {
		t.Fatalf("%d downloads with templates", len(ds))
	}
	for key, c := range ds {
		// The controller: slot 0 of the target, by the path of the CIP
		// connection, and the Identity read over the same route on the same
		// TCP connection.
		route, identities := "", map[string]bool{}
		for _, m := range ms {
			if m.conv != key.conv || !m.a.OK() || len(m.q.Path) == 0 {
				continue
			}
			switch {
			case m.q.Service == cip.ServiceForwardOpen && m.q.Path.String() == cip.ConnectionManagerPath().String():
				fo, err1 := cip.DecodeForwardOpen(m.q.Data, false)
				fr, err2 := cip.DecodeForwardOpenReply(m.a.Data)
				if err1 == nil && err2 == nil && fr.OTConnID == key.conn {
					route = fo.Path[:1].String()
				}
			case m.q.Service == cip.ServiceGetAttributesAll && m.q.Path.String() == cip.ObjectPath(cip.ClassIdentity, 1).String():
				id, err := cip.DecodeIdentity(m.a.Data)
				if err != nil {
					t.Fatal(err)
				}
				identities[fmt.Sprintf("%s %s %s", m.route, id.ProductName, id.Revision)] = true
			}
		}
		if want := "[port 1:0] 1756-L61/B LOGIX5561 16.20"; route != "[port 1:0]" || len(identities) != 1 || !identities[want] {
			t.Errorf("route %q, identities %v, want %q", route, identities, want)
		}
		if len(c.templates) != 10 || len(c.answers) != 10 {
			t.Fatalf("%d templates, %d definitions", len(c.templates), len(c.answers))
		}
		cl := logix.NewClient(c)
		arrays, nested := 0, 0
		for id, a := range c.templates {
			tm, err := cl.Template(context.Background(), uint16(id))
			if err != nil {
				t.Fatalf("template %#x: %v", id, err)
			}
			if tm.Handle != a.handle || tm.Size != a.size || len(tm.Members) != int(a.members) || tm.Name == "" || strings.Contains(tm.Name, ";") {
				t.Errorf("template %#x: %+v, attributes %+v", id, tm, a)
			}
			checkTemplate(t, tm, func(id uint16) uint32 { return c.templates[uint32(id)].size })
			for _, m := range tm.Members {
				// A member that is an array of BOOL is an array of DWORD: Info
				// counts DWORDs. This says nothing about the dimensions of a tag.
				if m.Type.Atomic() == cip.TypeDWORD && !m.Type.IsStruct() {
					arrays++
					if m.Type.Dims() != 1 || 4*uint32(m.Info) != tm.Size {
						t.Errorf("%s: %+v in %d octets", tm.Name, m, tm.Size)
					}
				}
				if m.Type.IsStruct() {
					nested++
				}
			}
		}
		if arrays != 1 || nested < 4 {
			t.Errorf("%d arrays of BOOL, %d nested types", arrays, nested)
		}
	}
}

// Templates of one number in two controllers, or in two downloads to one,
// are kept apart. Always run, with made-up messages.
func TestCaptureDownloadScope(t *testing.T) {
	write := func(conv int, conn uint32, id uint32, handle uint8) []message {
		q := func(s cip.Service, d ...byte) message {
			return message{conv: conv, conn: conn, q: cip.Request{Service: s, Path: cip.ObjectPath(cip.ClassTemplate, id), Data: d}, a: cip.Response{Service: s}}
		}
		return []message{
			q(cip.ServiceCreate, 1, 0, 4, 0, 8, 0, 0, 0),
			q(cip.ServiceSetAttributeList, 5, 0, 1, 0, handle, 0, 2, 0, 1, 0, 5, 0, 4, 0, 0, 0, 6, 0, 0, 0, 8, 0, 0),
			q(0x4D, 0, 0, 0, 0, 12, 0, handle, 0, 0xC4, 0, 0, 0, 0, 0, 'T', 0, 'M', 0),
		}
	}
	first := write(1, 7, 0x123, 1)
	ms := slices.Concat(first, first[1:], // a repetition within the download
		write(2, 7, 0x123, 2), write(1, 8, 0x123, 3), write(1, 7, 0x123, 4))
	ds := downloads(t, ms)
	want := map[download]uint16{{1, 7, 0}: 1, {2, 7, 0}: 2, {1, 8, 0}: 3, {1, 7, 1}: 4}
	if len(ds) != len(want) {
		t.Fatalf("%d downloads", len(ds))
	}
	for key, handle := range want {
		c := ds[key]
		if c == nil || c.templates[0x123].handle != handle || len(c.answers) != 1 {
			t.Errorf("%+v: %+v", key, c)
		}
	}
	// Two values for one template in one download do not overwrite each other.
	if a, ok := merge(attributes{handle: 1, words: 8}, attributes{handle: 2}); ok {
		t.Errorf("merged to %+v", a)
	}
}

// The emulation answers the recorded tag list requests: the same names,
// types and dimensions as the controller for the tags it can hold. Attribute
// 7, the octets of an element, is 0 in the emulation, and a BOOL has no bit
// position there (docs/LIMITATIONS.md).
func TestLocalCaptureTagServerLists(t *testing.T) {
	r := localRecording(t, "logix-discovery")
	c := discovery(t, r)
	ts := logix.NewTagServer()
	held := 0
	for program, ss := range c.lists {
		for _, s := range ss {
			if st := logix.SymbolType(s.typ); !st.IsStruct() && !st.IsSystem() {
				var dims []int
				for _, d := range s.dims[:st.Dims()] {
					dims = append(dims, int(d))
				}
				if err := ts.AddTag(program+"."+s.name, st.Atomic(), dims...); err != nil {
					t.Fatal(err)
				}
				held++
			}
		}
	}
	srv, err := server.New(server.WithIOAddress("127.0.0.1:0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	ts.Attach(srv)
	if err := srv.Listen("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve() }()
	cl, err := client.Dial(context.Background(), srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cl.Close() })
	lists := 0
	for _, m := range messages(r) {
		if m.q.Service != cip.ServiceGetInstanceAttributeList {
			continue
		}
		resp, err := cl.Do(context.Background(), m.q)
		if err != nil {
			t.Fatalf("frame %d: %v", m.frame, err)
		}
		lists++
		got := map[string]symbol{}
		for _, s := range symbols(t, resp.Data) {
			got[s.name] = s
		}
		for _, s := range symbols(t, m.a.Data) {
			if s.typ&0x9000 != 0 {
				continue // a structure or an entry of the system
			}
			g, ok := got[s.name]
			typ := s.typ
			if typ&0xFF == uint16(cip.TypeBOOL) {
				typ &^= 0x0700
			}
			if !ok || g.typ != typ || g.dims != s.dims || g.size != 0 {
				t.Errorf("%s: the emulation answers %+v, the controller %+v", s.name, g, s)
			}
			held--
		}
	}
	if lists != 2 || held != 0 {
		t.Errorf("%d lists, %d tags not listed", lists, held)
	}
}
