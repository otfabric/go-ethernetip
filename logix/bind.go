// SPDX-License-Identifier: MIT

package logix

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"reflect"
	"sort"
	"strconv"
	"strings"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
)

// ErrMismatch reports a Go type that is not the type of the tag it was bound
// to. Every *[MismatchError] matches it.
var ErrMismatch = errors.New("logix: the Go type is not the tag's")

// ErrAccess reports a write to a tag that the controller does not list as
// Read/Write, or a value that may not be accessed as a whole; nothing was
// sent.
var ErrAccess = errors.New("logix: access not allowed")

// MismatchError says in what a Go type differs from the type of a tag.
type MismatchError struct {
	Tag string
	// Problems has one line for each difference, the first 32 of them.
	Problems []string
}

// Error returns all the differences in one line.
func (e *MismatchError) Error() string {
	return fmt.Sprintf("%v %s: %s", ErrMismatch, e.Tag, strings.Join(e.Problems, "; "))
}

// Is makes a MismatchError match [ErrMismatch].
func (e *MismatchError) Is(target error) bool { return target == ErrMismatch }

const maxProblems = 32

// BindOption configures [Bind].
type BindOption func(*bindOptions)

type bindOptions struct{ byMember, unchecked, accessUnverified bool }

// ByMember reads a structure member by member, by name, instead of as a
// whole. It is the way the manual gives for the types that may not be read
// as a whole: predefined, Add-On-Defined and module-defined ones, types that
// contain them, and types with a member whose external access is None. The
// Go type then needs only the members of interest. The members are read in
// several requests, so they are not of one instant.
func ByMember() BindOption { return func(o *bindOptions) { o.byMember = true } }

// WithoutChangeCheck makes a binding do without class 0xAC, for a target
// that does not have it: a download between Bind and a later access is then
// noticed only when it changes the type of the tag as a whole or closes the
// session.
func WithoutChangeCheck() BindOption { return func(o *bindOptions) { o.unchecked = true } }

// WithoutAccessCheck lets a binding write a tag whose external access the
// controller does not tell, and leaves it to the controller to refuse the
// write. It is for a target without attribute 10 of the Symbol object. A tag
// that is known to be read-only is refused all the same.
func WithoutAccessCheck() BindOption { return func(o *bindOptions) { o.accessUnverified = true } }

// Binding is a tag, or an element or member of one, with the Go type T that
// was compared with the type the controller gives it. It is safe for
// concurrent use.
//
// A binding ends with a change of the controller's tags (class 0xAC), with
// [Client.Refresh] and with the session: then Read and Write fail with
// [ErrChanged], and the tag has to be bound again.
type Binding[T any] struct {
	c      *Client
	tag    string
	path   cip.Path
	opts   bindOptions
	access ExternalAccess
	root   *node
	leaves []leaf
	// leavesErr says why there are no leaves: there are too many.
	leavesErr error
	gen       uint64
}

// Bind compares T with the type of the tag and returns the binding when they
// agree. It reads the tag list of the tag's scope and the templates it
// needs, no value, and writes nothing. A difference is a [MismatchError]
// that names every member it is about.
//
//	bool                                BOOL
//	int8, int16, int32, int64           SINT, INT, DINT, LINT
//	uint8, uint16, uint32, uint64       USINT, UINT, UDINT, ULINT
//	float32, float64                    REAL, LREAL
//	string                              STRING
//	[N]T                                an array of one dimension, of N
//	[N]bool                             a BOOL array, N a multiple of 32
//	struct                              a structure
//
// The exported fields of a struct are members by their name or by the name
// in their tag, `logix:"Name"`, without regard to case; `logix:"-"` leaves a
// field out. A struct has every member of the structure, unless it is read
// [ByMember]. The layout comes from the controller's template and never from
// the order of the fields.
//
// A structure is bound as a whole only when 1756-PM020H allows it
// ([KindStruct]) and its template is unambiguous; otherwise Bind fails with
// [ErrAccess] or a [MismatchError], and ByMember is the alternative.
//
// Bind asks for the external access of the tag, whether or not the client
// has [WithExternalAccess]. The binding writes only when the answer is
// Read/Write: a tag that is read-only, whose access has a value of unknown
// meaning, or whose access the controller does not tell can be read, and its
// writes fail with [ErrAccess] before anything is sent ([WithoutAccessCheck]
// changes the last two). The access of a single member is in neither the tag
// list nor the template: the controller alone applies it.
func Bind[T any](ctx context.Context, c *Client, tag string, opts ...BindOption) (*Binding[T], error) {
	b := &Binding[T]{c: c, tag: tag}
	for _, o := range opts {
		o(&b.opts)
	}
	path, err := tagPath(tag)
	if err != nil {
		return nil, err
	}
	b.path = path
	if !b.opts.unchecked {
		if _, err := c.CheckChanges(ctx); errors.Is(err, ErrNoChangeMark) {
			return nil, fmt.Errorf("%w (WithoutChangeCheck binds without it)", err)
		} else if err != nil {
			return nil, err
		}
	}
	b.gen = c.generation()
	r, err := c.resolveTag(ctx, path, tag, true)
	if err != nil {
		return nil, err
	}
	b.access = r.tag.Access
	if t := r.elem.typ; t.IsStruct() && t.Template() != StringTemplate.ID && !b.opts.byMember {
		if err := c.wholeAllowed(ctx, r, tag); err != nil {
			return nil, err
		}
	}
	cp := compiler{ctx: ctx, c: c, byMember: b.opts.byMember}
	b.root = cp.compile(reflect.TypeFor[T](), r.elem, tag, 0)
	switch {
	case cp.err != nil:
		return nil, cp.err
	case len(cp.problems) > 0:
		return nil, &MismatchError{Tag: tag, Problems: cp.problems}
	}
	if b.leaves, b.leavesErr = b.root.leaves(tag); b.leavesErr != nil && b.opts.byMember {
		return nil, b.leavesErr // as a whole, only WriteMembers needs them
	}
	if c.generation() != b.gen {
		return nil, fmt.Errorf("%w while %s was bound", ErrChanged, tag)
	}
	return b, nil
}

// Tag returns the name the binding was made with.
func (b *Binding[T]) Tag() string { return b.tag }

// current fails when the controller changed since Bind.
func (b *Binding[T]) current(ctx context.Context) error {
	if !b.opts.unchecked {
		if _, err := b.c.CheckChanges(ctx); err != nil {
			return err
		}
	}
	if b.c.generation() != b.gen {
		return fmt.Errorf("%w: %s", ErrChanged, b.tag)
	}
	return nil
}

// Read reads the value. The controller's change mark is read after it, and a
// value read across a change is not returned.
func (b *Binding[T]) Read(ctx context.Context) (T, error) {
	var out, zero T
	rv := reflect.ValueOf(&out).Elem()
	if b.opts.byMember && b.root.hasStruct() {
		reads := make([]TagRead, len(b.leaves))
		for i, l := range b.leaves {
			reads[i] = TagRead{Tag: l.tag, Count: l.n.requestCount()}
		}
		rs, err := b.c.ReadTags(ctx, reads)
		if err != nil {
			return zero, err
		}
		if err := b.current(ctx); err != nil {
			return zero, err
		}
		for i, r := range rs {
			if r.Err != nil {
				return zero, fmt.Errorf("%s: %w", r.Tag, r.Err)
			}
			if err := b.leaves[i].n.decodeValue(b.leaves[i].of(rv), r.Value); err != nil {
				return zero, fmt.Errorf("%s: %w", r.Tag, err)
			}
		}
		return out, nil
	}
	v, err := b.c.read(ctx, b.path, b.root.requestCount())
	if err != nil {
		return zero, err
	}
	if err := b.current(ctx); err != nil {
		return zero, err
	}
	if err := b.root.decodeValue(rv, v); err != nil {
		return zero, fmt.Errorf("%s: %w", b.tag, err)
	}
	return out, nil
}

// Write writes the whole value, in this order: the octets of a structure
// that are no member of T (hidden members, unused bits, padding) are read,
// so that they go back as they were; the change mark is read, and nothing is
// written when it changed; the value is written, once; the change mark is
// read again. When it changed around the write, or the write has no answer,
// the error matches [ErrOutcomeUnknown].
//
// A binding [ByMember] of a structure has no Write: use WriteMembers.
//
// Write is not a transaction. Between the read and the write the program or
// another client may set an unused bit, which the write then sets back, and
// a value larger than one request is written in several.
func (b *Binding[T]) Write(ctx context.Context, v T) error {
	if b.opts.byMember && b.root.hasStruct() {
		return fmt.Errorf("%w: %s is bound by member: name the members to write (WriteMembers)", ErrAccess, b.tag)
	}
	if err := b.writable(); err != nil {
		return err
	}
	base := make([]byte, b.root.octets())
	if b.root.hasStruct() {
		cur, err := b.c.read(ctx, b.path, b.root.requestCount())
		if err != nil {
			return fmt.Errorf("%w: nothing written: read before the write: %w", errNotReached, err)
		}
		if err := b.root.checkValue(cur); err != nil {
			return fmt.Errorf("%s: %w", b.tag, err)
		}
		base = cur.Data
	}
	val, err := b.root.encodeValue(reflect.ValueOf(&v).Elem(), base)
	if err != nil {
		return fmt.Errorf("%s: %w", b.tag, err)
	}
	if err := b.current(ctx); err != nil {
		return fmt.Errorf("%w: nothing written: %w", errNotReached, err)
	}
	if err := b.c.write(ctx, b.path, val); err != nil {
		if OutcomeOf(err) == OutcomeUnknown && !errors.Is(err, ErrOutcomeUnknown) {
			err = fmt.Errorf("%w: %w", ErrOutcomeUnknown, err)
		}
		return err
	}
	if err := b.current(ctx); err != nil {
		return fmt.Errorf("%w: written, then: %w", ErrOutcomeUnknown, err)
	}
	return nil
}

// WriteMembers writes the named members of v and no others, each by its own
// name, with one outcome each ([Client.WriteTags]). A name is relative to
// the binding ("Speed", "Limit.High", "Fans[1].Speed"); that of a structure
// or of an array of structures stands for all members in it. The change mark
// is read before and after, as in Write: when it changed before, nothing is
// written; when it changed after, the error matches [ErrOutcomeUnknown] and
// so do the outcomes that were OutcomeWritten.
func (b *Binding[T]) WriteMembers(ctx context.Context, v T, names ...string) ([]WriteResult, error) {
	if !b.root.hasStruct() || len(names) == 0 {
		return nil, fmt.Errorf("%w: %d members of %s to write", ethernetip.ErrInvalidOption, len(names), b.tag)
	}
	if err := b.writable(); err != nil {
		return nil, err
	}
	if b.leavesErr != nil {
		return nil, b.leavesErr
	}
	rv := reflect.ValueOf(&v).Elem()
	var writes []TagWrite
	done := map[int]bool{}
	for _, name := range names {
		found := false
		for i, l := range b.leaves {
			if !l.within(b.tag, name) {
				continue
			}
			found = true
			if done[i] {
				continue
			}
			done[i] = true
			val, err := l.n.encodeValue(l.of(rv), make([]byte, l.n.octets()))
			if err != nil {
				return nil, fmt.Errorf("%s: %w", l.tag, err)
			}
			writes = append(writes, TagWrite{Tag: l.tag, Value: val})
		}
		if !found {
			return nil, fmt.Errorf("%w: %s has no member %q", ethernetip.ErrInvalidOption, b.tag, name)
		}
	}
	if err := b.current(ctx); err != nil {
		return nil, fmt.Errorf("%w: nothing written: %w", errNotReached, err)
	}
	rs, err := b.c.WriteTags(ctx, writes)
	if err != nil {
		return rs, err
	}
	if err := b.current(ctx); err != nil {
		err = fmt.Errorf("%w: written, then: %w", ErrOutcomeUnknown, err)
		for i := range rs {
			if rs[i].Outcome == OutcomeWritten {
				rs[i].Outcome, rs[i].Err = OutcomeUnknown, err
			}
		}
		return rs, err
	}
	return rs, nil
}

// writable refuses a tag that the controller did not list as Read/Write.
func (b *Binding[T]) writable() error {
	switch {
	case b.access == AccessReadWrite, b.access == AccessUnknown && b.opts.accessUnverified:
		return nil
	case b.access == AccessUnknown:
		return fmt.Errorf("%w: the controller does not tell the external access of %s (WithoutAccessCheck leaves it to the controller)", ErrAccess, b.tag)
	default:
		return fmt.Errorf("%w: the external access of %s is %s", ErrAccess, b.tag, b.access)
	}
}

// heldTags is a tag list that is kept; access says that the external access
// was asked for, whatever the answer.
type heldTags struct {
	tags   []Tag
	access bool
}

// scopeTags returns the tag list of a scope, kept until the controller
// changes; with access, one the controller was asked for the external access
// of. A controller that refuses that request is asked again without it: the
// access of its tags stays AccessUnknown.
func (c *Client) scopeTags(ctx context.Context, program string, access bool) ([]Tag, error) {
	key := strings.ToLower(program)
	c.mu.Lock()
	c.checkSessionLocked()
	held, ok := c.tagLists[key]
	gen := c.gen
	c.mu.Unlock()
	if ok && (held.access || !access) {
		return held.tags, nil
	}
	ts, err := c.listTags(ctx, program, access)
	var refused *ethernetip.CIPError
	if access && errors.As(err, &refused) {
		ts, err = c.listTags(ctx, program, false)
	}
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.checkSessionLocked()
	if c.gen == gen {
		c.tagLists[key] = heldTags{tags: ts, access: access}
	}
	return ts, nil
}

// element is what the controller says of a value: its type, and its length
// when it is an array. For a BOOL member of a structure bit is its bit.
type element struct {
	typ   SymbolType // without dimensions
	array bool
	n     int // elements; bits of a BOOL array
	bit   int // -1 when not a bit
}

type resolved struct {
	tag  Tag // the tag the path starts at
	elem element
}

// resolveTag finds what a path names in the tag list and the templates.
func (c *Client) resolveTag(ctx context.Context, path cip.Path, name string, access bool) (resolved, error) {
	program, i := "", 0
	sym, _ := path[0].(cip.SymbolSegment)
	full := sym.Name
	if strings.HasPrefix(strings.ToLower(sym.Name), "program:") {
		// ParseTag gives a program a tag.
		program, i = sym.Name, 1
		sym, _ = path[1].(cip.SymbolSegment)
		full = program + "." + sym.Name
	}
	tags, err := c.scopeTags(ctx, program, access)
	if err != nil {
		return resolved{}, err
	}
	var r resolved
	found := false
	for _, t := range tags {
		if strings.EqualFold(t.Name, full) {
			r.tag, found = t, true
			break
		}
	}
	if !found {
		return r, fmt.Errorf("%w: the controller lists no tag %s", ethernetip.ErrInvalidOption, full)
	}
	k, err := c.kindOf(ctx, r.tag)
	if err != nil {
		return r, err
	}
	if k == KindSystem || k == KindProgram {
		return r, fmt.Errorf("%w: %s is a tag of the controller itself", ErrAccess, full)
	}
	if r.elem, err = tagElement(r.tag); err != nil {
		return r, err
	}
	for _, seg := range path[i+1:] {
		switch s := seg.(type) {
		case cip.LogicalSegment:
			if !r.elem.array || int64(s.Value) >= int64(r.elem.n) || r.elem.typ.Atomic() == cip.TypeBOOL && !r.elem.typ.IsStruct() {
				return r, fmt.Errorf("%w: %s: index %d", ethernetip.ErrInvalidOption, name, s.Value)
			}
			r.elem.array, r.elem.n = false, 1
		case cip.SymbolSegment:
			if r.elem.array || !r.elem.typ.IsStruct() {
				return r, fmt.Errorf("%w: %s: %s is not a member of a structure", ethernetip.ErrInvalidOption, name, s.Name)
			}
			t, err := c.Template(ctx, r.elem.typ.Template())
			if err != nil {
				return r, err
			}
			m := t.member(s.Name)
			if m == nil {
				return r, fmt.Errorf("%w: %s: %s has no member %s", ethernetip.ErrInvalidOption, name, t.Name, s.Name)
			}
			if r.elem, err = memberElement(*m); err != nil {
				return r, fmt.Errorf("%w: %s: %w", ErrMismatch, name, err)
			}
		}
	}
	return r, nil
}

// member returns the visible member of a name, without regard to case.
func (t *Template) member(name string) *Member {
	for i := range t.Members {
		if m := &t.Members[i]; !m.Hidden() && strings.EqualFold(m.Name, name) {
			return m
		}
	}
	return nil
}

// tagElement returns the element of a tag of the tag list.
func tagElement(t Tag) (element, error) {
	e := element{typ: t.Type &^ (3 << symDimShift), n: 1, bit: -1}
	switch t.Type.Dims() {
	case 0:
		return e, nil
	case 1:
		e.array, e.n = true, int(min(t.Dims[0], math.MaxInt32))
	default:
		return e, fmt.Errorf("%w: %s has %d dimensions; Bind takes one", ethernetip.ErrUnsupported, t.Name, t.Type.Dims())
	}
	if !e.typ.IsStruct() && e.typ.Atomic() == cip.TypeDWORD {
		// A BOOL array is listed as DWORDs, its length in bits.
		e.typ = NewAtomicType(cip.TypeBOOL, 0, 0)
	}
	return e, nil
}

// memberElement returns the element of a template member (1756-PM020H, page
// 47: the info word is the length of an array or the bit of a BOOL).
func memberElement(m Member) (element, error) {
	e := element{typ: m.Type &^ (3 << symDimShift), n: 1, bit: -1}
	if m.Type.Dims() > 1 {
		return e, fmt.Errorf("member %s has %d dimensions", m.Name, m.Type.Dims())
	}
	if !m.Type.IsStruct() && m.Type.Atomic() == cip.TypeBOOL {
		if m.Type.Dims() > 0 {
			return e, fmt.Errorf("member %s is an array of BOOL, which controllers give as DWORDs", m.Name)
		}
		e.bit = int(m.Info)
		return e, nil
	}
	if m.Type.Dims() == 0 && m.Info == 0 {
		return e, nil
	}
	e.array, e.n = true, int(m.Info)
	if !m.Type.IsStruct() && m.Type.Atomic() == cip.TypeDWORD {
		// The array counts DWORDs here, as pycomm3 reads it.
		e.typ, e.n = NewAtomicType(cip.TypeBOOL, 0, 0), 32*e.n
	}
	return e, nil
}

// wholeAllowed fails with ErrAccess when the manual does not allow the value
// to be read and written as a whole.
func (c *Client) wholeAllowed(ctx context.Context, r resolved, name string) error {
	k, err := c.kindOf(ctx, r.tag)
	if err != nil {
		return err
	}
	if k == KindStruct {
		return nil
	}
	why := "it is a " + k.String() + " tag"
	if k == KindRestricted {
		if why, err = c.restricted(ctx, r.tag.Type.Template(), nil); err != nil {
			return err
		}
	}
	return fmt.Errorf("%w: %s as a whole: %s; bind it ByMember", ErrAccess, name, why)
}

// node is a Go value compared with a value of the controller.
type node struct {
	name   string // the member
	index  int    // the Go field
	off    int    // the offset in the structure around it
	bit    int    // the bit of a BOOL member at off, -1 otherwise
	typ    cip.DataType
	str    bool
	tmpl   *Template
	fields []*node
	array  bool
	n      int // elements; bits of a BOOL array
	size   int // octets of an element
}

func (n *node) bools() bool     { return n.array && n.typ == cip.TypeBOOL }
func (n *node) hasStruct() bool { return n.tmpl != nil }

// requestCount is the element count of the tag services.
func (n *node) requestCount() int {
	if n.bools() {
		return n.n / 32
	}
	return n.n
}

func (n *node) octets() int {
	if n.bools() {
		return n.n / 8
	}
	return n.n * n.size
}

// compiler compares Go types with the controller's types.
type compiler struct {
	ctx      context.Context
	c        *Client
	byMember bool
	problems []string
	err      error
	nodes    int
}

func (p *compiler) problem(format string, a ...any) *node {
	if len(p.problems) < maxProblems {
		p.problems = append(p.problems, fmt.Sprintf(format, a...))
	}
	return nil
}

var goTypes = map[reflect.Kind]cip.DataType{
	reflect.Bool: cip.TypeBOOL,
	reflect.Int8: cip.TypeSINT, reflect.Int16: cip.TypeINT, reflect.Int32: cip.TypeDINT, reflect.Int64: cip.TypeLINT,
	reflect.Uint8: cip.TypeUSINT, reflect.Uint16: cip.TypeUINT, reflect.Uint32: cip.TypeUDINT, reflect.Uint64: cip.TypeULINT,
	reflect.Float32: cip.TypeREAL, reflect.Float64: cip.TypeLREAL,
}

// compile compares rt with e; at names the value in problems.
func (p *compiler) compile(rt reflect.Type, e element, at string, depth int) *node {
	if p.err != nil {
		return nil
	}
	if p.nodes++; p.nodes > maxFields || depth > maxNesting {
		return p.problem("%s: more than %d members, or nested more than %d deep", at, maxFields, maxNesting)
	}
	n := &node{bit: e.bit, n: 1}
	if rt.Kind() == reflect.Array {
		if !e.array {
			return p.problem("%s: %s for one value", at, rt)
		}
		if rt.Len() != e.n || e.n == 0 {
			return p.problem("%s: %s for an array of %d", at, rt, e.n)
		}
		n.array, n.n, rt = true, e.n, rt.Elem()
	} else if e.array {
		return p.problem("%s: %s for an array of %d", at, rt, e.n)
	}
	if !e.typ.IsStruct() {
		have := e.typ.Atomic()
		want, ok := goTypes[rt.Kind()]
		if !ok || want != have {
			return p.problem("%s: Go type %s, controller type %s", at, rt, have)
		}
		if n.array && want == cip.TypeBOOL && n.n%32 != 0 {
			return p.problem("%s: BOOL array of %d, not a multiple of 32", at, n.n)
		}
		n.typ, n.size = want, want.Size()
		return n
	}
	if e.typ.Template() == StringTemplate.ID {
		if rt.Kind() != reflect.String {
			return p.problem("%s: Go type %s, controller type STRING", at, rt)
		}
		n.str, n.size = true, StringSize
		return n
	}
	t, err := p.c.Template(p.ctx, e.typ.Template())
	if err != nil {
		p.err = err
		return nil
	}
	if rt.Kind() != reflect.Struct {
		return p.problem("%s: Go type %s, controller type %s", at, rt, t.Name)
	}
	if t.Size == 0 || int64(t.Size)*int64(n.n) > maxReadData {
		return p.problem("%s: %d elements of %s of %d octets", at, n.n, t.Name, t.Size)
	}
	n.tmpl, n.size = t, int(t.Size)
	p.members(n, rt, at, depth)
	return n
}

// members compares the fields of a struct with the members of n's template.
func (p *compiler) members(n *node, rt reflect.Type, at string, depth int) {
	used := map[*Member]string{}
	for i := range rt.NumField() {
		f := rt.Field(i)
		name, tagged := f.Tag.Lookup("logix")
		if name == "-" {
			continue
		}
		if !f.IsExported() || f.Anonymous {
			p.problem("%s: field %s of %s is embedded or not exported; leave it out with `logix:\"-\"`", at, f.Name, rt)
			continue
		}
		if !tagged || name == "" {
			name = f.Name
		}
		m := n.tmpl.member(name)
		if m == nil {
			p.problem("%s.%s: %s has no such member", at, name, n.tmpl.Name)
			continue
		}
		if other, ok := used[m]; ok {
			p.problem("%s.%s: fields %s and %s for one member", at, m.Name, other, f.Name)
			continue
		}
		used[m] = f.Name
		e, err := memberElement(*m)
		if err != nil {
			p.problem("%s: %v", at, err)
			continue
		}
		s := p.compile(f.Type, e, at+"."+m.Name, depth+1)
		if p.err != nil {
			return
		}
		if s == nil {
			continue
		}
		if !p.byMember && int64(m.Offset) > int64(n.size) {
			p.problem("%s.%s: offset %d beyond the %d octets of %s", at, m.Name, m.Offset, n.size, n.tmpl.Name)
			continue
		}
		s.name, s.index, s.off = m.Name, i, int(min(int64(m.Offset), math.MaxInt32))
		n.fields = append(n.fields, s)
	}
	if p.byMember {
		return
	}
	for i := range n.tmpl.Members {
		if m := &n.tmpl.Members[i]; !m.Hidden() && used[m] == "" {
			p.problem("%s.%s: %s has no field for it", at, m.Name, rt)
		}
	}
	if len(p.problems) == 0 {
		p.layout(n, at)
	}
}

// layout refuses a template whose octets are not one thing each: a member
// beyond the structure, two members in one place, a BOOL that is not a bit
// of a hidden SINT (1756-PM020H, page 49).
func (p *compiler) layout(n *node, at string) {
	type span struct {
		from, to int
		name     string
	}
	var spans []span
	hosts := map[int]bool{}
	for _, m := range n.tmpl.Members {
		if m.Hidden() && !m.Type.IsStruct() && m.Type.Atomic() == cip.TypeSINT && m.Type.Dims() == 0 && m.Info == 0 && int64(m.Offset) < int64(n.size) {
			hosts[int(m.Offset)] = true
			spans = append(spans, span{int(m.Offset), int(m.Offset) + 1, m.Name})
		} else if m.Hidden() {
			p.problem("%s: the hidden member %s of %s is not a SINT in it", at, m.Name, n.tmpl.Name)
			return
		}
	}
	bits := map[[2]int]string{}
	for _, f := range n.fields {
		if f.bit >= 0 {
			if f.bit > 7 || !hosts[f.off] {
				p.problem("%s.%s: bit %d at offset %d is in no hidden SINT", at, f.name, f.bit, f.off)
			} else if other := bits[[2]int{f.off, f.bit}]; other != "" {
				p.problem("%s.%s: the bit of %s", at, f.name, other)
			}
			bits[[2]int{f.off, f.bit}] = f.name
			continue
		}
		spans = append(spans, span{f.off, f.off + f.octets(), f.name})
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].from < spans[j].from })
	end, last := 0, ""
	for _, s := range spans {
		if s.from < end {
			p.problem("%s.%s: overlaps %s", at, s.name, last)
		}
		if s.to > n.size {
			p.problem("%s.%s: beyond the %d octets of %s", at, s.name, n.size, n.tmpl.Name)
		}
		if s.to > end {
			end, last = s.to, s.name
		}
	}
}

// leaf is a member that is read and written by its own name: an atomic
// value, a STRING, or an array of them.
type leaf struct {
	tag   string
	n     *node
	steps []int // field and element indices from the bound value
}

// leaves returns the leaves of n, whose name is tag.
func (n *node) leaves(tag string) ([]leaf, error) {
	var out []leaf
	var walk func(n *node, tag string, steps []int) error
	walk = func(n *node, tag string, steps []int) error {
		if n.tmpl == nil {
			if len(out) >= maxFields {
				return fmt.Errorf("%w: more than %d members", ethernetip.ErrInvalidOption, maxFields)
			}
			out = append(out, leaf{tag: tag, n: n, steps: steps})
			return nil
		}
		for i := range n.n {
			at, st := tag, steps
			if n.array {
				at = tag + "[" + strconv.Itoa(i) + "]"
				st = append(steps[:len(steps):len(steps)], i)
			}
			for _, f := range n.fields {
				if err := walk(f, at+"."+f.name, append(st[:len(st):len(st)], f.index)); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return out, walk(n, tag, nil)
}

// of returns the leaf's place in the bound value.
func (l leaf) of(v reflect.Value) reflect.Value {
	for _, i := range l.steps {
		if v.Kind() == reflect.Array {
			v = v.Index(i)
		} else {
			v = v.Field(i)
		}
	}
	return v
}

// within reports whether the leaf is the member name of the tag, or in it.
func (l leaf) within(tag, name string) bool {
	rel := strings.TrimPrefix(l.tag[len(tag):], ".")
	if len(name) == 0 || len(rel) < len(name) || !strings.EqualFold(rel[:len(name)], name) {
		return false
	}
	return len(rel) == len(name) || rel[len(name)] == '.' || rel[len(name)] == '['
}

// checkValue fails when v is not of the type and size n was compared with.
func (n *node) checkValue(v Value) error {
	want := n.value(nil)
	if v.Type != want.Type || v.Handle != want.Handle || len(v.Data) != n.octets() {
		return fmt.Errorf("%w: the controller answered %s of %d octets, not %s of %d", ErrMismatch, v.typeName(), len(v.Data), want.typeName(), n.octets())
	}
	return nil
}

// value returns data as a value of n's type.
func (n *node) value(data []byte) Value {
	v := Value{Type: n.typ, Count: n.requestCount(), Data: data}
	switch {
	case n.bools():
		v.Type = cip.TypeDWORD
	case n.str:
		v.Handle = StringHandle
	case n.tmpl != nil:
		v.Handle = n.tmpl.Handle
	}
	return v
}

func (n *node) decodeValue(rv reflect.Value, v Value) error {
	if err := n.checkValue(v); err != nil {
		return err
	}
	return n.decode(rv, v.Data)
}

// decode sets rv from the octets of n, whose number was checked.
func (n *node) decode(rv reflect.Value, b []byte) error {
	if n.bools() {
		for i := range n.n {
			rv.Index(i).SetBool(b[i/8]>>(i%8)&1 != 0)
		}
		return nil
	}
	if !n.array {
		return n.decodeOne(rv, b)
	}
	for i := range n.n {
		if err := n.decodeOne(rv.Index(i), b[i*n.size:(i+1)*n.size]); err != nil {
			return err
		}
	}
	return nil
}

func (n *node) decodeOne(rv reflect.Value, b []byte) error {
	switch {
	case n.tmpl != nil:
		for _, f := range n.fields {
			fv := rv.Field(f.index)
			if f.bit >= 0 {
				fv.SetBool(b[f.off]>>f.bit&1 != 0)
				continue
			}
			if err := f.decode(fv, b[f.off:f.off+f.octets()]); err != nil {
				return fmt.Errorf("%s: %w", f.name, err)
			}
		}
		return nil
	case n.str:
		s, err := Value{Handle: StringHandle, Count: 1, Data: b}.Text(0)
		if err == nil {
			rv.SetString(s)
		}
		return err
	}
	v := Value{Type: n.typ, Count: 1, Data: b}
	switch rv.Kind() {
	case reflect.Bool:
		rv.SetBool(b[0] != 0)
	case reflect.Float32, reflect.Float64:
		x, err := v.Float(0)
		rv.SetFloat(x)
		return err
	case reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		x, err := v.Uint(0)
		rv.SetUint(x)
		return err
	default:
		x, err := v.Int(0)
		rv.SetInt(x)
		return err
	}
	return nil
}

// encodeValue returns rv as a value, written over base: what no field
// stands for stays as it is there.
func (n *node) encodeValue(rv reflect.Value, base []byte) (Value, error) {
	b := append([]byte(nil), base...)
	if err := n.encode(rv, b); err != nil {
		return Value{}, err
	}
	return n.value(b), nil
}

func (n *node) encode(rv reflect.Value, b []byte) error {
	if n.bools() {
		for i := range n.n {
			setBit(&b[i/8], i%8, rv.Index(i).Bool())
		}
		return nil
	}
	if !n.array {
		return n.encodeOne(rv, b)
	}
	for i := range n.n {
		if err := n.encodeOne(rv.Index(i), b[i*n.size:(i+1)*n.size]); err != nil {
			return err
		}
	}
	return nil
}

func setBit(b *byte, bit int, on bool) {
	if on {
		*b |= 1 << bit
	} else {
		*b &^= 1 << bit
	}
}

func (n *node) encodeOne(rv reflect.Value, b []byte) error {
	switch {
	case n.tmpl != nil:
		for _, f := range n.fields {
			fv := rv.Field(f.index)
			if f.bit >= 0 {
				setBit(&b[f.off], f.bit, fv.Bool())
				continue
			}
			if err := f.encode(fv, b[f.off:f.off+f.octets()]); err != nil {
				return fmt.Errorf("%s: %w", f.name, err)
			}
		}
		return nil
	case n.str:
		s := rv.String()
		if len(s) > StringCapacity {
			return fmt.Errorf("%w: STRING of %d octets", ErrType, len(s))
		}
		// The octets after the text stay as they are.
		binary.LittleEndian.PutUint32(b, uint32(len(s)&0x7F))
		copy(b[4:], s)
		return nil
	}
	var v Value
	var err error
	switch rv.Kind() {
	case reflect.Bool:
		x := int64(0)
		if rv.Bool() {
			x = 1
		}
		v, err = Ints(cip.TypeBOOL, x)
	case reflect.Float32, reflect.Float64:
		v, err = Floats(n.typ, rv.Float())
	case reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		v, err = Uints(n.typ, rv.Uint())
	default:
		v, err = Ints(n.typ, rv.Int())
	}
	copy(b, v.Data)
	return err
}
