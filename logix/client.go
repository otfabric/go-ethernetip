// SPDX-License-Identifier: MIT

package logix

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/client"
	"github.com/otfabric/go-ethernetip/internal/held"
)

// Client reads and writes the tags of a Logix controller over a
// client.Doer: a *client.Client (unconnected, usually routed to the
// controller's slot with client.WithRoute) or a *client.Conn (Class 3, as
// Logix tools use). It is safe for concurrent use.
type Client struct {
	d client.Doer
	clientOptions

	// What was read from the controller, dropped as a whole when it changed
	// (dropLocked): gen counts the drops, mark is the last change mark and
	// session the session it was read over.
	mu        sync.Mutex
	gen       uint64
	mark      *ChangeMark
	session   sessionLink
	templates map[uint16]*Template
	tagLists  map[string]heldTags // by lower-case program, "" for the controller
}

// ClientOption configures a [Client]. [New] returns the error of an option
// with a value that it cannot have.
type ClientOption func(*clientOptions) error

type clientOptions struct {
	maxData int
	// The bounds of ListTags and Template.
	maxListReplies, maxListData, maxTemplateReplies int

	externalAccess bool
}

// atLeast sets *to, or fails when n is below least.
func atLeast(to *int, what string, n, least int) error {
	if n < least {
		return fmt.Errorf("%w: logix: %s %d is below %d", ethernetip.ErrInvalidOption, what, n, least)
	}
	*to = n
	return nil
}

// WithMaxData sets the largest data a request or reply may carry before
// the fragmented services are used: about the connection size of a Class 3
// connection less 40 octets, and 480 for unconnected messaging (the
// default). Over a *client.Conn, whose size a request must fit, the default
// is its size less 40 octets when that is smaller than 480 (and at least 64).
// n below 64 is an error.
func WithMaxData(n int) ClientOption {
	return func(o *clientOptions) error { return atLeast(&o.maxData, "largest data", n, 64) }
}

// WithMaxTagListReplies sets the most replies ListTags reads before it
// stops with ethernetip.ErrProtocol: the requests a controller that keeps
// answering with partial transfers can draw. Default 65536, as for a
// fragmented read; n below 1 is an error.
func WithMaxTagListReplies(n int) ClientOption {
	return func(o *clientOptions) error { return atLeast(&o.maxListReplies, "replies of a tag list", n, 1) }
}

// WithMaxTagListData sets the most octets of replies ListTags reads before
// it stops with ethernetip.ErrProtocol: what the list may hold. Default
// 16 MiB, as for a fragmented read; n below 1 is an error.
func WithMaxTagListData(n int) ClientOption {
	return func(o *clientOptions) error { return atLeast(&o.maxListData, "data of a tag list", n, 1) }
}

// WithMaxTemplateReplies sets the most Read_Template replies Template reads
// for one definition before it stops with ethernetip.ErrProtocol. Default
// 65536, as for a fragmented read; n below 1 is an error.
func WithMaxTemplateReplies(n int) ClientOption {
	return func(o *clientOptions) error { return atLeast(&o.maxTemplateReplies, "replies of a template", n, 1) }
}

// WithExternalAccess makes ListTags ask for each tag's external access
// (attribute 10 of the Symbol object) and set Tag.Access. Controllers have it
// since firmware revision 18, as pycomm3 knows it; what an older one answers
// to the request is not known here, so it is off by default. [Bind] does not
// depend on it: it asks for the access of the tag it binds.
func WithExternalAccess() ClientOption {
	return func(o *clientOptions) error { o.externalAccess = true; return nil }
}

// New returns a client of the controller d speaks to. It fails with
// ethernetip.ErrInvalidOption when d is nil or an option has a value that it
// cannot have.
func New(d client.Doer, opts ...ClientOption) (*Client, error) {
	if d == nil {
		return nil, fmt.Errorf("%w: logix: nil Doer", ethernetip.ErrInvalidOption)
	}
	c := &Client{d: d, templates: map[uint16]*Template{}, tagLists: map[string]heldTags{},
		clientOptions: clientOptions{maxData: 480, maxListReplies: maxReadFragments, maxListData: maxReadData, maxTemplateReplies: maxReadFragments}}
	// A Class 3 connection smaller than the default carries less: its size
	// less 40 octets (WithMaxData overrides it).
	if cn, ok := d.(interface {
		Options() client.ConnectionOptions
	}); ok {
		if n := int(cn.Options().Size) - 40; n >= 64 && n < c.maxData {
			c.maxData = n
		}
	}
	for _, o := range opts {
		if err := o(&c.clientOptions); err != nil {
			return nil, err
		}
	}
	return c, nil
}

func tagPath(name string) (cip.Path, error) {
	tp, err := ParseTag(name)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ethernetip.ErrInvalidOption, err)
	}
	if tp.Bit >= 0 {
		return nil, fmt.Errorf("%w: %q addresses a bit: read the integer, or use WriteBit", ethernetip.ErrInvalidOption, name)
	}
	return tp.Path, nil
}

// Read reads count elements of a tag (or of an element or member of one)
// with Read Tag, continuing with Read Tag Fragmented while the controller
// answers with partial transfers.
func (c *Client) Read(ctx context.Context, tag string, count int) (Value, error) {
	path, err := tagPath(tag)
	if err != nil {
		return Value{}, err
	}
	return c.read(ctx, path, count)
}

func (c *Client) read(ctx context.Context, path cip.Path, count int) (Value, error) {
	cnt, err := elementCount(count)
	if err != nil {
		return Value{}, err
	}
	resp, err := c.d.Do(ctx, cip.Request{Service: cip.ServiceReadTag, Path: path, Data: cip.AppendUint16(nil, cnt)})
	partial := err != nil && resp.Status == cip.StatusPartialTransfer
	if err != nil && !partial {
		return Value{}, err
	}
	v, data, err := decodeRead(resp.Data)
	if err != nil {
		return Value{}, err
	}
	v.Count = count
	// want is the size of the elements when the type gives it: a reply
	// beyond it ends the read at once.
	want := 0
	if n := v.ElemSize(); !v.IsStruct() && n > 0 {
		want = n * count
	}
	for fragments := 1; partial; fragments++ {
		if want > 0 && len(data) > want {
			break
		}
		if fragments >= maxReadFragments {
			return Value{}, fmt.Errorf("%w: fragmented read of more than %d fragments", ethernetip.ErrProtocol, maxReadFragments)
		}
		off, err := fragmentOffset(len(data))
		if err != nil {
			return Value{}, err
		}
		req := cip.AppendUint16(nil, cnt)
		req = cip.AppendUint32(req, off)
		resp, err = c.d.Do(ctx, cip.Request{Service: cip.ServiceReadTagFragmented, Path: path, Data: req})
		partial = err != nil && resp.Status == cip.StatusPartialTransfer
		if err != nil && !partial {
			return Value{}, err
		}
		fv, more, err := decodeRead(resp.Data)
		if err != nil {
			return Value{}, err
		}
		if fv.Type != v.Type || fv.Handle != v.Handle {
			return Value{}, fmt.Errorf("%w: fragment of %s in a read of %s", ethernetip.ErrProtocol, fv, v)
		}
		if len(more) == 0 && partial {
			return Value{}, fmt.Errorf("%w: empty partial transfer", ethernetip.ErrProtocol)
		}
		data = append(data, more...)
	}
	v.Data = data
	if want > 0 && len(data) != want {
		return v, fmt.Errorf("%w: %d octets for %d elements of %s", ethernetip.ErrProtocol, len(data), count, v.Type)
	}
	return v, nil
}

// maxReadData bounds the data of a fragmented read (a controller that
// keeps answering with partial transfers cannot make it grow without end)
// and of a write.
const maxReadData = 1 << 24

// maxReadFragments bounds the replies of a fragmented read, so that a
// controller sending tiny fragments cannot keep the client asking: 16 MiB
// in fragments of 480 octets (unconnected messaging) takes about 35000.
const maxReadFragments = 1 << 16

// elementCount returns the element count of a tag service, 1 to 65535.
func elementCount(n int) (uint16, error) {
	if n < 1 {
		return 0, fmt.Errorf("%w: count %d", ethernetip.ErrInvalidOption, n)
	}
	if n > 0xFFFF {
		return 0, fmt.Errorf("%w: count %d", ethernetip.ErrInvalidOption, n)
	}
	return uint16(n), nil
}

// fragmentOffset returns the offset of a fragmented read, which stops at
// maxReadData octets.
func fragmentOffset(n int) (uint32, error) {
	if n < 0 {
		return 0, fmt.Errorf("%w: fragment offset %d", ethernetip.ErrInvalidOption, n)
	}
	if n > maxReadData {
		return 0, fmt.Errorf("%w: fragmented read beyond 16 MiB", ethernetip.ErrProtocol)
	}
	return uint32(n), nil
}

func decodeRead(b []byte) (Value, []byte, error) {
	r := cip.NewReader(b)
	t, h, ok := decodeType(r)
	if err := r.Err(); err != nil {
		return Value{}, nil, fmt.Errorf("%w: Read Tag reply: %w", ethernetip.ErrProtocol, err)
	}
	if !ok {
		return Value{}, nil, fmt.Errorf("%w: Read Tag reply: type code 0x%02X%02X", ethernetip.ErrProtocol, b[1], b[0])
	}
	return Value{Type: t, Handle: h}, append([]byte(nil), r.Rest()...), nil
}

// Write writes v to a tag (or an element or member of one) with Write
// Tag, or Write Tag Fragmented when the data is larger than the client's
// maximum. The value's type must be the tag's. A write is never sent again
// by the client; [OutcomeOf] tells what its error says about the tag.
func (c *Client) Write(ctx context.Context, tag string, v Value) error {
	path, err := tagPath(tag)
	if err != nil {
		return err
	}
	return c.write(ctx, path, v)
}

// writeRequest is the Write Tag request of v.
func writeRequest(path cip.Path, v Value) (cip.Request, error) {
	cnt, err := elementCount(v.Count)
	if err != nil || len(v.Data) == 0 || len(v.Data) > maxReadData {
		return cip.Request{}, fmt.Errorf("%w: value of type %s, %d elements in %d octets", ethernetip.ErrInvalidOption, v.typeName(), v.Count, len(v.Data))
	}
	return cip.Request{Service: cip.ServiceWriteTag, Path: path, Data: append(cip.AppendUint16(v.appendType(nil), cnt), v.Data...)}, nil
}

// write writes v. No request is sent twice. When a fragment fails after
// others were taken, the error matches ErrOutcomeUnknown.
func (c *Client) write(ctx context.Context, path cip.Path, v Value) error {
	req, err := writeRequest(path, v)
	if err != nil {
		return err
	}
	if len(v.Data) <= c.maxData {
		_, err := c.d.Do(ctx, req)
		return err
	}
	cnt, err := elementCount(v.Count)
	if err != nil {
		return err
	}
	step := c.maxData
	if n := v.ElemSize(); n > 0 && n < step {
		step -= step % n
	}
	for off := 0; off < len(v.Data); off += step {
		end := min(off+step, len(v.Data))
		// off is below len(v.Data), at most maxReadData.
		req := cip.AppendUint16(v.appendType(nil), cnt)
		req = cip.AppendUint32(req, uint32(int64(off)&0xFFFFFFFF))
		if _, err := c.d.Do(ctx, cip.Request{Service: cip.ServiceWriteTagFragmented, Path: path, Data: append(req, v.Data[off:end]...)}); err != nil {
			if off > 0 {
				return fmt.Errorf("%w: %d of %d octets taken: %w", ErrOutcomeUnknown, off, len(v.Data), err)
			}
			return err
		}
	}
	return nil
}

// WriteBit sets or clears one bit of an integer tag with Read-Modify-Write
// Tag; the name ends in the bit number ("Flags.3"). size is the integer's
// size in octets (1, 2, 4 or 8).
func (c *Client) WriteBit(ctx context.Context, tag string, size int, set bool) error {
	tp, err := ParseTag(tag)
	if err != nil {
		return fmt.Errorf("%w: %w", ethernetip.ErrInvalidOption, err)
	}
	if tp.Bit < 0 || (size != 1 && size != 2 && size != 4 && size != 8) || tp.Bit >= 8*size {
		return fmt.Errorf("%w: bit write of %q on %d octets", ethernetip.ErrInvalidOption, tag, size)
	}
	or := make([]byte, size)
	and := make([]byte, size)
	for i := range and {
		and[i] = 0xFF
	}
	if set {
		or[tp.Bit/8] |= 1 << (tp.Bit % 8)
	} else {
		and[tp.Bit/8] &^= 1 << (tp.Bit % 8)
	}
	// size is 1, 2, 4 or 8 (checked above).
	data := cip.AppendUint16(nil, uint16(max(min(size, 8), 0)))
	data = append(append(data, or...), and...)
	_, err = c.d.Do(ctx, cip.Request{Service: cip.ServiceReadModifyWriteTag, Path: tp.Path, Data: data})
	return err
}

// msp sends a Multiple Service Packet; it uses the method of the doer when
// it has one.
func msp(ctx context.Context, d client.Doer, reqs []cip.Request) ([]cip.Response, error) {
	type multi interface {
		MultipleService(context.Context, []cip.Request) ([]cip.Response, error)
	}
	if m, ok := d.(multi); ok {
		resps, err := m.MultipleService(ctx, reqs)
		if err == nil && len(resps) != len(reqs) {
			// A doer of the application's: a client checks this itself.
			return nil, fmt.Errorf("%w: %d answers to %d requests of a Multiple Service Packet", ethernetip.ErrProtocol, len(resps), len(reqs))
		}
		return resps, err
	}
	return nil, fmt.Errorf("%w: the doer has no MultipleService", ethernetip.ErrUnsupported)
}

// Tag is an entry of the controller's tag list.
type Tag struct {
	// Instance is the Symbol object instance.
	Instance uint32
	// Name is the tag's name; program-scoped tags of ListTags(program) are
	// returned with the "Program:Name." prefix.
	Name string
	Type SymbolType
	// Dims are the array dimensions (zero when absent).
	Dims [3]uint32
	// Access is the tag's external access: AccessUnknown unless the client
	// asks for it (WithExternalAccess).
	Access ExternalAccess
}

// ListTags reads the tag list of the Symbol object with Get Instance
// Attribute List (0x55): controller-scoped tags when program is "", the
// tags of a program ("Program:Main") otherwise. System tags and the names
// of programs are included as the controller reports them; Browse tells
// them apart. A tag whose external access is None is not in the controller's
// list (1756-PM020H, page 40). Like a
// fragmented read, the list stops with ethernetip.ErrProtocol beyond 16
// MiB of replies or 65536 replies (WithMaxTagListData,
// WithMaxTagListReplies).
func (c *Client) ListTags(ctx context.Context, program string) ([]Tag, error) {
	return c.listTags(ctx, program, c.externalAccess)
}

// listTags is ListTags, with each tag's external access when access is set.
func (c *Client) listTags(ctx context.Context, program string, access bool) ([]Tag, error) {
	var prefix cip.Path
	if program != "" {
		if !strings.HasPrefix(strings.ToLower(program), "program:") {
			program = "Program:" + program
		}
		prefix = cip.Path{cip.SymbolSegment{Name: program}}
	}
	var out []Tag
	next := uint32(0)
	size := 0
	for replies := 1; ; replies++ {
		if replies > c.maxListReplies {
			return out, fmt.Errorf("%w: tag list of more than %d replies", ethernetip.ErrProtocol, c.maxListReplies)
		}
		start := next
		path := append(append(cip.Path{}, prefix...), cip.ClassSegment(cip.ClassSymbol), cip.InstanceSegment(next))
		data := []byte{3, 0, 1, 0, 2, 0, 8, 0} // name, type, dimensions
		if access {
			data = append(data, 10, 0)
			data[0]++
		}
		resp, err := c.d.Do(ctx, cip.Request{Service: cip.ServiceGetInstanceAttributeList, Path: path, Data: data})
		partial := err != nil && resp.Status == cip.StatusPartialTransfer
		if err != nil && !partial {
			return out, err
		}
		// Compared with what is left, so that a limit near the largest int
		// cannot wrap the sum.
		if len(resp.Data) > c.maxListData-size {
			return out, fmt.Errorf("%w: tag list beyond %d octets", ethernetip.ErrProtocol, c.maxListData)
		}
		size += len(resp.Data)
		r := cip.NewReader(resp.Data)
		n := 0
		for r.Len() > 0 && r.Err() == nil {
			t := Tag{Instance: r.Uint32()}
			t.Name = r.String()
			t.Type = SymbolType(r.Uint16())
			for i := range t.Dims {
				t.Dims[i] = r.Uint32()
			}
			if access {
				t.Access = externalAccess(r.Uint8())
			}
			if r.Err() != nil {
				break
			}
			if program != "" {
				t.Name = program + "." + t.Name
			}
			out = append(out, t)
			next = t.Instance + 1
			n++
		}
		if err := r.Err(); err != nil {
			return out, fmt.Errorf("%w: tag list: %w", ethernetip.ErrProtocol, err)
		}
		if !partial {
			return out, nil
		}
		if n == 0 {
			return out, fmt.Errorf("%w: empty partial tag list", ethernetip.ErrProtocol)
		}
		if next <= start {
			// The instances must advance, or the list never ends.
			return out, fmt.Errorf("%w: tag list does not advance past instance %d", ethernetip.ErrProtocol, start)
		}
	}
}

// Template reads a structure template (Template object instance id): its
// attributes, then its definition with Read_Template (at most 65536
// replies, like a fragmented read; WithMaxTemplateReplies). Templates are
// kept until CheckChanges sees a change, Refresh is called or the client
// below opens another session. The result is a copy: changing it changes
// nothing for the client or for another caller.
func (c *Client) Template(ctx context.Context, id uint16) (*Template, error) {
	t, err := c.template(ctx, id)
	if err != nil {
		return nil, err
	}
	return t.clone(), nil
}

// template is Template without the copy: its result is shared and must not be
// changed.
func (c *Client) template(ctx context.Context, id uint16) (*Template, error) {
	if id == stringTemplateID {
		return stringTemplate, nil
	}
	c.mu.Lock()
	c.checkSessionLocked()
	t, gen := c.templates[id], c.gen
	c.mu.Unlock()
	if t != nil {
		return t, nil
	}
	if held.IsOnly(ctx) {
		return nil, held.ErrNotHeld
	}
	path := cip.ObjectPath(cip.ClassTemplate, uint32(id))
	resp, err := c.d.Do(ctx, cip.Request{Service: cip.ServiceGetAttributeList, Path: path, Data: []byte{4, 0, 4, 0, 5, 0, 2, 0, 1, 0}})
	if err != nil {
		return nil, err
	}
	attrs, err := decodeTemplateAttributes(resp.Data)
	if err != nil {
		return nil, fmt.Errorf("%w: template attributes: %w", ethernetip.ErrProtocol, err)
	}
	total := readLen(attrs.words)
	if total <= 0 || total > maxDefinition {
		return nil, fmt.Errorf("%w: template definition of %d words", ethernetip.ErrProtocol, attrs.words)
	}
	var def []byte
	for replies := 1; len(def) < total; replies++ {
		if replies > c.maxTemplateReplies {
			return nil, fmt.Errorf("%w: template definition of more than %d replies", ethernetip.ErrProtocol, c.maxTemplateReplies)
		}
		// len(def) is below total, at most maxDefinition.
		off := uint32(int64(len(def)) & 0xFFFFFFFF)
		size := uint16(max(min(total-len(def), 0xFFFF), 0))
		req := cip.AppendUint32(nil, off)
		req = cip.AppendUint16(req, size)
		resp, err := c.d.Do(ctx, cip.Request{Service: cip.ServiceReadTemplate, Path: path, Data: req})
		partial := err != nil && resp.Status == cip.StatusPartialTransfer
		if err != nil && !partial {
			return nil, err
		}
		if len(resp.Data) == 0 {
			break
		}
		def = append(def, resp.Data...)
		if !partial {
			break
		}
	}
	name, members, err := parseDefinition(def, int(attrs.members))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ethernetip.ErrProtocol, err)
	}
	t = &Template{ID: id, Name: name, Handle: attrs.handle, Size: attrs.size, Members: members}
	c.mu.Lock()
	c.checkSessionLocked()
	if c.gen == gen {
		c.templates[id] = t
	}
	c.mu.Unlock()
	return t, nil
}

// maxDefinition bounds the template definition the client reads, in
// octets.
const maxDefinition = 1 << 20

// templateAttributes are the attributes of a Template instance that
// Template reads: 1 the structure handle, 2 the member count, 4 the
// definition size in 32-bit words and 5 the structure size in octets.
type templateAttributes struct {
	handle, members uint16
	words, size     uint32
}

// decodeTemplateAttributes decodes the Get_Attribute_List reply for the
// attributes 4, 5, 2 and 1 of a Template instance: each exactly once, with
// success.
func decodeTemplateAttributes(b []byte) (templateAttributes, error) {
	var a templateAttributes
	r := cip.NewReader(b)
	if n := r.Uint16(); n != 4 && r.Err() == nil {
		return a, fmt.Errorf("%d of 4", n)
	}
	var seen [6]bool
	for i := 0; i < 4 && r.Err() == nil; i++ {
		id, st := r.Uint16(), r.Uint16()
		if r.Err() != nil {
			break
		}
		if st != 0 {
			return a, fmt.Errorf("attribute %d: status 0x%02X", id, st)
		}
		switch id {
		case 1:
			a.handle = r.Uint16()
		case 2:
			a.members = r.Uint16()
		case 4:
			a.words = r.Uint32()
		case 5:
			a.size = r.Uint32()
		default:
			return a, fmt.Errorf("attribute %d not requested", id)
		}
		if seen[id] {
			return a, fmt.Errorf("attribute %d twice", id)
		}
		seen[id] = true
	}
	if err := r.Err(); err != nil {
		return a, err
	}
	return a, nil
}

// DecodeStruct decodes the first element of a structure value, reading
// the templates of id and of its nested structures from the controller.
func (c *Client) DecodeStruct(ctx context.Context, id uint16, v Value) ([]Field, error) {
	t, err := c.template(ctx, id)
	if err != nil {
		return nil, err
	}
	if !v.IsStruct() || v.Handle != t.Handle {
		return nil, fmt.Errorf("%w: value %s is not of template %s", ErrType, v, t.Name)
	}
	var lookupErr error
	lookup := func(sub uint16) *Template {
		st, err := c.template(ctx, sub)
		if err != nil {
			lookupErr = errors.Join(lookupErr, err)
			return nil
		}
		return st
	}
	f, err := t.Decode(v.Data, lookup)
	if err == nil {
		err = lookupErr
	}
	return f, err
}

// ProgramName reads the controller's program (project) name from the
// Program Name object (0x64), as Logix programming tools show it.
func (c *Client) ProgramName(ctx context.Context) (string, error) {
	resp, err := c.d.Do(ctx, cip.Request{Service: cip.ServiceGetAttributesAll, Path: cip.ObjectPath(cip.ClassProgramName, 1)})
	if err != nil {
		return "", err
	}
	r := cip.NewReader(resp.Data)
	s := r.String()
	if err := r.Err(); err != nil {
		return "", fmt.Errorf("%w: program name: %w", ethernetip.ErrProtocol, err)
	}
	return s, nil
}
