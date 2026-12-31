// SPDX-License-Identifier: MIT

package logix

import (
	"context"
	"encoding/binary"
	"fmt"
	"maps"
	"math"
	"slices"
	"sort"
	"strings"
	"sync"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/server"
)

// Logix extended status codes (general status 0xFF).
const (
	ExtAccessBeyondEnd uint16 = 0x2105
	ExtTypeMismatch    uint16 = 0x2107
)

// TagServer emulates the tag database of a Logix controller on a
// server.Server: symbolic and instance addressing of tags, Read Tag, Write
// Tag and their fragmented forms, Read-Modify-Write, the Symbol object's
// tag list, the Template object and the Program Name object. It is meant
// for tests and simulators, not as a controller.
//
// A TagServer is safe for concurrent use.
type TagServer struct {
	maxReply    int
	maxUnconn   int
	programName string

	mu sync.RWMutex
	database
	onWrite   func(name string)
	checkRd   func(name string) cip.GeneralStatus
	intercept func(ctx context.Context, r TagRequest, serve func() cip.Response) cip.Response
	checkWr   func(ctx context.Context, name string, v Value) cip.GeneralStatus
}

// database is what a download replaces.
type database struct {
	tags      map[string]*tagEntry // by lower-case full name
	byInst    map[uint32]*tagEntry
	programs  map[string]uint32 // lower-case "program:x" -> instance
	progNames map[uint32]string
	templates map[uint16]*Template
	order     []uint16                    // the templates as added: a type after those it contains
	members   map[uint16][]ExternalAccess // of a template's members, when set
	whole     map[uint16]ExternalAccess   // the least of all members, nested ones too
	nextInst  uint32
	mark      ChangeMark
	gen       int // counts the databases (see Replace)
}

func newDatabase() database {
	return database{
		tags:      map[string]*tagEntry{},
		byInst:    map[uint32]*tagEntry{},
		programs:  map[string]uint32{},
		progNames: map[uint32]string{},
		templates: map[uint16]*Template{StringTemplate.ID: new(StringTemplate)},
		order:     []uint16{StringTemplate.ID},
		members:   map[uint16][]ExternalAccess{},
		whole:     map[uint16]ExternalAccess{StringTemplate.ID: AccessReadWrite},
		nextInst:  1,
		mark:      ChangeMark{Attr1: 1, Attr2: 1, Attr3: fnvOffset, Attr4: fnvOffset, Attr10: 1},
	}
}

type tagEntry struct {
	name    string // as declared, without the program
	program string // "Program:Main" or ""
	inst    uint32
	typ     SymbolType
	tmpl    *Template
	dims    [3]uint32
	data    []byte
	access  ExternalAccess
	// constant: no originator writes it.
	constant bool
	alias    *alias
}

// alias is what a tag that stands for another one stands for. It has no data.
type alias struct {
	of    *tagEntry // may be an alias itself
	path  cip.Path  // from of
	bit   int       // of the integer at path, or -1
	depth int       // aliases to the storage, this one included
}

// maxAliases is how many aliases may follow each other: as many as package
// l5x follows by default.
const maxAliases = 16

func (t *tagEntry) fullName() string {
	if t.program != "" {
		return t.program + "." + t.name
	}
	return t.name
}

func (t *tagEntry) elemSize() int {
	if t.tmpl != nil {
		return int(t.tmpl.Size)
	}
	if t.typ.Atomic() == cip.TypeBOOL && t.typ.Dims() > 0 {
		return 4
	}
	return t.typ.Atomic().Size()
}

func (t *tagEntry) elements() int {
	n := 1
	for i := 0; i < t.typ.Dims(); i++ {
		n *= int(t.dims[i])
	}
	if t.typ.Atomic() == cip.TypeBOOL && t.typ.Dims() > 0 && t.tmpl == nil {
		n = (n + 31) / 32
	}
	return n
}

// size returns the octets of the tag, in 64 bits: three dimensions of up
// to 2^20 and a template size of up to 2^32 overflow an int on 32-bit
// platforms. A size above 2^24 may be returned as any value above it.
func (t *tagEntry) size() int64 {
	n := int64(1)
	for i := 0; i < t.typ.Dims(); i++ {
		n *= int64(t.dims[i]) // at most 2^60
	}
	if t.typ.Atomic() == cip.TypeBOOL && t.typ.Dims() > 0 && t.tmpl == nil {
		return (n + 31) / 32 * 4
	}
	if n > 1<<24 {
		return n // every element is at least one octet
	}
	if t.tmpl != nil {
		return n * int64(t.tmpl.Size)
	}
	return n * int64(t.typ.Atomic().Size())
}

// TagServerOption configures a [TagServer].
type TagServerOption func(*TagServer)

// WithProgramName sets the name the Program Name object returns; default
// "OTFabric".
func WithProgramName(name string) TagServerOption {
	return func(ts *TagServer) { ts.programName = name }
}

// WithMaxReply sets the largest reply data of connected requests; larger
// reads become partial transfers. Default 3990, which suits a 4000 octet
// Large_Forward_Open connection. Unconnected replies are at most 480.
func WithMaxReply(n int) TagServerOption {
	return func(ts *TagServer) {
		if n >= 64 {
			ts.maxReply = n
		}
	}
}

// NewTagServer returns an empty tag database.
func NewTagServer(opts ...TagServerOption) *TagServer {
	ts := &TagServer{
		maxReply:    3990,
		maxUnconn:   480,
		programName: "OTFabric",
		database:    newDatabase(),
	}
	for _, o := range opts {
		o(ts)
	}
	return ts
}

// The constants of the 32-bit FNV-1a hash.
const (
	fnvOffset = 2166136261
	fnvPrime  = 16777619
)

// changed gives the database another change mark after its tags, templates or
// their access changed in what the arguments say. Which of its values a
// controller changes, and how, is not documented: here the attributes 3 and 4
// follow from all changes so far, so that another database has another mark,
// and attribute 10 counts them. ts.mu is held.
func (ts *TagServer) changed(what ...any) {
	h := ts.mark.Attr3
	for _, b := range fmt.Appendf(nil, "%v", what) {
		h = (h ^ uint32(b)) * fnvPrime
	}
	ts.mark.Attr3, ts.mark.Attr4 = h, h
	ts.mark.Attr10++
}

// ChangeMark returns the values the emulation answers for class 0xAC. They
// change with every tag, alias, template, external access and constant, and
// with Replace; a tag's value does not change them. They are the emulation's
// own: no controller has them.
func (ts *TagServer) ChangeMark() ChangeMark {
	ts.mu.RLock()
	defer ts.mu.RUnlock()
	return ts.mark
}

// SetAccess sets the external access of a tag; read/write until then. A tag
// with AccessNone is not in the tag list and is answered as one that does
// not exist (0x05). A write to a tag with AccessReadOnly is refused with
// general status 0x0F, before CheckWrite, as cB-Sigma's enip refuses it:
// what a controller answers in the two cases is not in 1756-PM020H. An alias
// has its own access and never more than what it stands for has left.
func (ts *TagServer) SetAccess(name string, a ExternalAccess) error {
	if a < AccessReadWrite || a > AccessNone {
		return fmt.Errorf("%w: external access %d", ethernetip.ErrInvalidOption, a)
	}
	ts.mu.Lock()
	defer ts.mu.Unlock()
	e := ts.tags[strings.ToLower(name)]
	if e == nil {
		return fmt.Errorf("%w: no tag %q", ethernetip.ErrInvalidOption, name)
	}
	if e.access != a {
		e.access = a
		ts.changed("access", strings.ToLower(name), a)
	}
	return nil
}

// OnWrite sets a function called with the full name of a tag after an
// originator wrote it, on the server's session goroutine, as a handler of
// the request (see server.Object): when it does not return normally, the
// server logs the failure with its stack and answers the request with
// general status 0x10 (device state conflict); the tag stays written.
func (ts *TagServer) OnWrite(f func(name string)) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	ts.onWrite = f
}

// CheckRead sets a function asked before a tag, or a part of it, is read,
// with the tag's full name: a status other than success is the answer
// instead of the data, as a controller answers for a tag it cannot serve
// now. It is called without the database's lock, as a handler of the
// request (see server.Object), so it may call the TagServer's methods (Get
// and Set included), and writes and Set go on while it runs. The request
// waits for it: it holds that request's session only, and a request of
// another session or the application's Set does not wait for it. A read it
// allows is served with the tag's data as it is after the check. A success
// returned after the server closed or the request's connection ended
// serves nothing (the request is answered with general status 0x10). A
// panic refuses the read (0x10), and a call of runtime.Goexit refuses it
// too (the request is not answered). nil (the default) serves every read.
func (ts *TagServer) CheckRead(f func(name string) cip.GeneralStatus) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	ts.checkRd = f
}

// CheckWrite sets a function asked before a write (Write Tag, its
// fragmented form or Read-Modify-Write) takes effect, with the tag's full
// name and the whole value of the tag as the write would leave it: a status
// other than success is the answer and the tag keeps its value. It is
// called without the database's lock, as a handler of the request (see
// server.Object), so it may take time (the request waits for it) and may
// call Get and Set; reads meanwhile see the tag's value from before the
// write. A taken write is then applied to the tag as it is: the elements it
// addresses are stored whole over what changed meanwhile, and a
// Read-Modify-Write modifies the current value. A write the database itself
// refuses (a type or a range that does not hold) is never asked. Each
// fragment of a fragmented write is a request of its own, asked on its own.
// ctx is the request's: server.PeerOf(ctx) is the originator, and it is
// canceled when the server closes or the request's connection ends; a
// success returned after that does not take effect (the request is
// answered with general status 0x10). A panic refuses the write (0x10), and
// a call of runtime.Goexit refuses it too (the request is not answered).
// It is supplemental to the server's Authorizer, which is asked first.
// nil (the default) takes every write.
func (ts *TagServer) CheckWrite(f func(ctx context.Context, name string, v Value) cip.GeneralStatus) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	ts.checkWr = f
}

// AddTemplate adds a structure template. Its ID (1 to 0x0FFF) and handle
// must be unique, it has at most 65535 members (attribute 2 is 16 bits)
// and its members must fit its size. Info of a BOOL member that is no array is
// its bit, 0 to 31, from the octet at Offset on.
func (ts *TagServer) AddTemplate(t Template) error {
	if t.ID == 0 || t.ID > 0x0FFF || t.Size == 0 || t.Name == "" {
		return fmt.Errorf("%w: template %q id %d size %d", ethernetip.ErrInvalidOption, t.Name, t.ID, t.Size)
	}
	if n := len(t.Members); n > 0xFFFF {
		return fmt.Errorf("%w: template %q of %d members, above 65535", ethernetip.ErrInvalidOption, t.Name, n)
	}
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if ts.templates[t.ID] != nil {
		return fmt.Errorf("%w: template %d exists", ethernetip.ErrInvalidOption, t.ID)
	}
	for _, o := range ts.templates {
		if o.Handle == t.Handle {
			return fmt.Errorf("%w: template handle 0x%04X in use", ethernetip.ErrInvalidOption, t.Handle)
		}
	}
	for _, m := range t.Members {
		n, err := ts.memberSize(m)
		if err != nil {
			return fmt.Errorf("%w: template %q member %q: %w", ethernetip.ErrInvalidOption, t.Name, m.Name, err)
		}
		if int64(m.Offset)+n > int64(t.Size) {
			return fmt.Errorf("%w: template %q member %q beyond its size %d", ethernetip.ErrInvalidOption, t.Name, m.Name, t.Size)
		}
	}
	t.Members = append([]Member(nil), t.Members...)
	ts.templates[t.ID] = &t
	ts.order = append(ts.order, t.ID)
	ts.whole[t.ID] = ts.leastMember(&t)
	ts.changed("template", t.ID, t.Name, t.Handle, t.Size, t.Members)
	return nil
}

// leastMember returns the least access of the members of t and of the types
// in it. ts.mu is held.
func (ts *TagServer) leastMember(t *Template) ExternalAccess {
	least := AccessReadWrite
	for _, a := range ts.members[t.ID] {
		least = max(least, a)
	}
	for _, m := range t.Members {
		if m.Type.IsStruct() {
			least = max(least, ts.whole[m.Type.Template()])
		}
	}
	return least
}

// SetMemberAccess sets the external access of a member of the template id, in
// every tag of that type; read/write until then. A structure with a member
// that is not read/write, in a type nested in it too, cannot be written as a
// whole, and one with a member of AccessNone cannot be read as a whole
// (1756-PM020H, page 33). A refused access to a member or a whole is answered
// with general status 0x0F, as SetAccess does; the manual has no status for
// it. A controller does not tell a client the access of a member, and neither
// does the emulation.
func (ts *TagServer) SetMemberAccess(id uint16, member string, a ExternalAccess) error {
	return ts.SetAllMemberAccess(id, map[string]ExternalAccess{member: a})
}

// SetAllMemberAccess is [TagServer.SetMemberAccess] for several members of a
// template, by name, in one step: all of them or, with an error, none.
func (ts *TagServer) SetAllMemberAccess(id uint16, access map[string]ExternalAccess) error {
	lower := make(map[string]ExternalAccess, len(access))
	for _, member := range slices.Sorted(maps.Keys(access)) {
		a, key := access[member], strings.ToLower(member)
		if a < AccessReadWrite || a > AccessNone {
			return fmt.Errorf("%w: external access %d", ethernetip.ErrInvalidOption, a)
		}
		if _, ok := lower[key]; ok {
			return fmt.Errorf("%w: member %q twice", ethernetip.ErrInvalidOption, member)
		}
		lower[key] = a
	}
	ts.mu.Lock()
	defer ts.mu.Unlock()
	t := ts.templates[id]
	if t == nil {
		return fmt.Errorf("%w: no template %d", ethernetip.ErrInvalidOption, id)
	}
	before := ts.members[id]
	if before == nil {
		before = slices.Repeat([]ExternalAccess{AccessReadWrite}, len(t.Members))
	}
	after, found := slices.Clone(before), map[string]bool{}
	for i := range t.Members {
		key := strings.ToLower(t.Members[i].Name)
		if a, ok := lower[key]; ok {
			after[i], found[key] = a, true
		}
	}
	for _, member := range slices.Sorted(maps.Keys(lower)) {
		if !found[member] {
			return fmt.Errorf("%w: template %q has no member %q", ethernetip.ErrInvalidOption, t.Name, member)
		}
	}
	if slices.Equal(after, before) {
		return nil
	}
	ts.members[id] = after
	// A template stands after those it contains: none before this one has it.
	for _, id := range ts.order[slices.Index(ts.order, id):] {
		ts.whole[id] = ts.leastMember(ts.templates[id])
	}
	ts.changed("member access", id, after)
	return nil
}

// memberSize returns the octets a member occupies, as resolve addresses
// it; structure members need their template added first. ts.mu is held.
func (ts *TagServer) memberSize(m Member) (int64, error) {
	count := int64(1)
	if m.Type.Dims() > 0 {
		count = int64(m.Info)
	}
	switch {
	case m.Type.IsStruct():
		sub := ts.templates[m.Type.Template()]
		if sub == nil {
			return 0, fmt.Errorf("no template %d", m.Type.Template())
		}
		if m.Info > 0 {
			count = int64(m.Info)
		}
		return int64(sub.Size) * count, nil
	case m.Type.Atomic() == cip.TypeBOOL:
		if m.Type.Dims() == 0 {
			if m.Info > 31 {
				return 0, fmt.Errorf("bit %d of a BOOL, above 31", m.Info)
			}
			return int64(m.Info/8) + 1, nil // to the octet that has the bit
		}
		return (int64(m.Info) + 31) / 32 * 4, nil
	}
	size := m.Type.Atomic().Size()
	if !m.Type.Atomic().Known() || size == 0 {
		return 0, fmt.Errorf("type %s", m.Type)
	}
	if m.Info > 0 {
		count = int64(m.Info)
	}
	return int64(size) * count, nil
}

// offsetOf returns the 32-bit offset of a fragmented service as an int;
// on a 32-bit platform an offset above MaxInt is clamped, which is beyond
// any tag.
func offsetOf(u uint32) int { return int(max(min(int64(u), math.MaxInt), 0)) }

func splitProgram(name string) (program, tag string, err error) {
	if strings.HasPrefix(strings.ToLower(name), "program:") {
		before, after, ok := strings.Cut(name, ".")
		if !ok {
			return "", "", fmt.Errorf("%w: %q", ErrTagName, name)
		}
		return before, after, nil
	}
	return "", name, nil
}

// AddTag adds an atomic tag (dims empty) or array (up to three
// dimensions). name may be program-scoped ("Program:Main.Speed") or an I/O
// module's controller-scoped tag ("Local:1:I"). Arrays of
// BOOL are stored as DWORDs, as in Logix.
func (ts *TagServer) AddTag(name string, t cip.DataType, dims ...int) error {
	if !t.Known() || t.Size() == 0 {
		return fmt.Errorf("%w: tag type %s", ethernetip.ErrInvalidOption, t)
	}
	return ts.add(name, NewAtomicType(t, len(dims), 0), dims)
}

// AddStructTag adds a structure tag or array of template id; the STRING
// template (StringTemplate.ID) is predefined.
func (ts *TagServer) AddStructTag(name string, id uint16, dims ...int) error {
	return ts.add(name, NewStructType(id, len(dims)), dims)
}

func (ts *TagServer) add(name string, typ SymbolType, dims []int) error {
	if len(dims) > 3 {
		return fmt.Errorf("%w: %d dimensions", ethernetip.ErrInvalidOption, len(dims))
	}
	e := &tagEntry{typ: typ, access: AccessReadWrite}
	for i, d := range dims {
		if d < 1 || d > 1<<20 {
			return fmt.Errorf("%w: dimension %d", ethernetip.ErrInvalidOption, d)
		}
		e.dims[i] = uint32(d)
	}
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if typ.IsStruct() {
		if e.tmpl = ts.templates[typ.Template()]; e.tmpl == nil {
			return fmt.Errorf("%w: no template %d", ethernetip.ErrInvalidOption, typ.Template())
		}
	}
	if e.size() > 1<<24 {
		return fmt.Errorf("%w: tag %q larger than 16 MiB", ethernetip.ErrInvalidOption, name)
	}
	if err := ts.insert(name, e); err != nil {
		return err
	}
	e.data = make([]byte, e.elements()*e.elemSize())
	ts.changed("tag", strings.ToLower(name), uint16(e.typ), e.dims)
	return nil
}

// insert gives e its name and an instance. ts.mu is held.
func (ts *TagServer) insert(name string, e *tagEntry) error {
	program, tag, err := splitProgram(name)
	if err != nil || !validSymbol(tag) && (program != "" || !validModuleTag(tag)) {
		return fmt.Errorf("%w: tag name %q", ethernetip.ErrInvalidOption, name)
	}
	key := strings.ToLower(name)
	if ts.tags[key] != nil {
		return fmt.Errorf("%w: tag %q exists", ethernetip.ErrInvalidOption, name)
	}
	if program != "" {
		pk := strings.ToLower(program)
		if _, ok := ts.programs[pk]; !ok {
			ts.programs[pk] = ts.nextInst
			ts.progNames[ts.nextInst] = program
			ts.nextInst++
		}
	}
	e.name, e.program, e.inst = tag, program, ts.nextInst
	ts.nextInst++
	ts.tags[key] = e
	ts.byInst[e.inst] = e
	return nil
}

// AddAlias adds a tag that stands for another one, or for an element, a member
// or a bit of it: target is a name as [ParseTag] takes it, with the program of
// a program's tag. The alias has no value of its own: who reads or writes it
// reads or writes the storage of the target, under either name. Of an array of
// BOOL an index counts DWORDs, as everywhere in this package: BOOL 33 of
// "Bits" is "Bits[1].1".
//
// The access through an alias is the least of its own, of the target's, of the
// members on the way and of the aliases between them, as they are at the time
// of a request; an alias of a constant is a constant. CheckRead, CheckWrite and
// OnWrite hear the name of the tag that has the storage, whichever name a
// client used.
//
// The tag list has an alias as a tag with the type of its target
// (1756-PM020H, page 41, has aliases in the list and does not say with which
// type) and with the access that is left.
func (ts *TagServer) AddAlias(name, target string) error {
	tp, err := ParseTag(target)
	if err != nil {
		return fmt.Errorf("%w: alias %q: %w", ethernetip.ErrInvalidOption, name, err)
	}
	ts.mu.Lock()
	defer ts.mu.Unlock()
	of, rest, fail := ts.find(tp.Path)
	if fail != nil {
		return fmt.Errorf("%w: alias %q: no tag %q", ethernetip.ErrInvalidOption, name, target)
	}
	a := &alias{of: of, path: rest, bit: tp.Bit, depth: 1}
	if of.alias != nil {
		a.depth += of.alias.depth
	}
	if a.depth > maxAliases {
		return fmt.Errorf("%w: alias %q: more than %d aliases follow each other", ethernetip.ErrInvalidOption, name, maxAliases)
	}
	t, fail := ts.resolve(of, rest, true)
	if fail != nil || !t.takeBit(tp.Bit) {
		return fmt.Errorf("%w: alias %q: %q is no tag, element, member or bit", ethernetip.ErrInvalidOption, name, target)
	}
	e := &tagEntry{access: AccessReadWrite, alias: a, tmpl: t.tmpl, dims: t.dimLen}
	switch {
	case t.tmpl != nil:
		e.typ = NewStructType(t.tmpl.ID, t.dims)
	case t.bool32:
		e.typ = NewAtomicType(cip.TypeBOOL, t.dims, 0)
	default:
		e.typ = NewAtomicType(t.typ, t.dims, 0)
	}
	if err := ts.insert(name, e); err != nil {
		return err
	}
	ts.changed("alias", strings.ToLower(name), strings.ToLower(target))
	return nil
}

// SetConstant says whether a tag is a constant: no originator writes it, and
// Set does. A refused write is answered with general status 0x0F. A client is
// not told which tags are constants: 1756-PM020H has nothing about them.
func (ts *TagServer) SetConstant(name string, constant bool) error {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	e := ts.tags[strings.ToLower(name)]
	if e == nil {
		return fmt.Errorf("%w: no tag %q", ethernetip.ErrInvalidOption, name)
	}
	if e.constant != constant {
		e.constant = constant
		ts.changed("constant", strings.ToLower(name), constant)
	}
	return nil
}

// Replace gives the emulation the tags, templates and program name of with,
// in one step, as a download gives a controller another project. The checks,
// Intercept, OnWrite and the limits of ts stay. The change mark becomes one
// that ts did not have before. Instance numbers are those of with, so that a number a
// client kept can lead to another tag, or to none. A request that waited for
// CheckRead or CheckWrite meanwhile is answered with general status 0x10 and
// changes nothing.
//
// The database is moved, not copied: with gives it away and has none of its
// tags and templates after it, only STRING, so that the two never share a
// value. It keeps its program name, checks, OnWrite and limits, gets another
// change mark, and may be filled and used again; what is to be served twice is
// built twice. The checks and OnWrite of with do not come along. If with
// serves clients itself, they see the empty database, and a request that waits
// in one of its checks is answered with 0x10 too. A Replace that returns an
// error has changed neither.
//
// The connections stay: whether a controller keeps them is not documented.
func (ts *TagServer) Replace(with *TagServer) error {
	if with == nil || with == ts {
		return fmt.Errorf("%w: no other tag server to replace the tags with", ethernetip.ErrInvalidOption)
	}
	with.mu.Lock()
	next, name := with.database, with.programName
	with.database = newDatabase()
	with.mark, with.gen = next.mark, next.gen+1
	with.changed("replaced")
	with.mu.Unlock()

	ts.mu.Lock()
	defer ts.mu.Unlock()
	mark := next.mark
	next.mark, next.gen = ts.mark, ts.gen+1
	ts.database, ts.programName = next, name
	ts.changed("replace", mark)
	return nil
}

// Get returns the whole value of a tag, or of what an alias stands for.
func (ts *TagServer) Get(name string) (Value, error) {
	ts.mu.RLock()
	defer ts.mu.RUnlock()
	e := ts.tags[strings.ToLower(name)]
	if e == nil {
		return Value{}, fmt.Errorf("%w: no tag %q", ethernetip.ErrInvalidOption, name)
	}
	t, _ := ts.resolve(e, nil, true) // a tag's own name resolves: AddAlias checked it
	return e.value(e.elements(), t.get(e.elements())), nil
}

func (e *tagEntry) value(count int, data []byte) Value {
	if e.tmpl != nil {
		return Value{Handle: e.tmpl.Handle, Count: count, Data: data}
	}
	t := e.typ.Atomic()
	if t == cip.TypeBOOL && e.typ.Dims() > 0 {
		t = cip.TypeDWORD
	}
	return Value{Type: t, Count: count, Data: data}
}

// Set replaces the whole value of a tag, or of what an alias stands for; the
// value's type and size must be the tag's. It is the controller's own doing:
// neither the external access nor a constant binds it, and no check or OnWrite
// is called.
func (ts *TagServer) Set(name string, v Value) error {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	e := ts.tags[strings.ToLower(name)]
	if e == nil {
		return fmt.Errorf("%w: no tag %q", ethernetip.ErrInvalidOption, name)
	}
	n := e.elements()
	want := e.value(n, nil)
	if v.Type != want.Type || v.Handle != want.Handle || len(v.Data) != n*e.elemSize() {
		return fmt.Errorf("%w: %s for tag %q of %s[%d]", ErrType, v, name, want.Type, n)
	}
	t, _ := ts.resolve(e, nil, true) // as in Get
	t.set(0, v.Data)
	return nil
}

// SetAll sets several values in one step, in their order: a request sees all
// of them or none. A name is one that [ParseTag] takes: a tag, an alias, an
// element, a member or a bit, and a value of several elements begins there.
// Any value that does not fit leaves all as they were. Like Set it is the
// controller's own doing.
//
// A client that reads several tags still asks for each on its own: a call
// between two of its reads gives it values from before and after.
func (ts *TagServer) SetAll(values []TagWrite) error {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	targets, err := ts.targets(values)
	if err != nil {
		return err
	}
	setAll(targets, values)
	return nil
}

// CheckAll reports whether logic could set these values, and sets none: it
// fails as SetAll does, and for a constant, which no logic writes. The mark is
// that of the tags it was checked against, for [TagServer.SetAllAt].
func (ts *TagServer) CheckAll(values []TagWrite) (ChangeMark, error) {
	ts.mu.RLock()
	defer ts.mu.RUnlock()
	targets, err := ts.targets(values)
	if err != nil {
		return ChangeMark{}, err
	}
	for i, t := range targets {
		if t.constant {
			return ChangeMark{}, fmt.Errorf("%w: %q is a constant", ethernetip.ErrInvalidOption, values[i].Tag)
		}
	}
	return ts.mark, nil
}

// SetAllAt is SetAll for the tags that had the change mark at. When they were
// replaced or declared in another way since ([TagServer.ChangeMark]), it
// returns [ErrChanged] and sets nothing.
func (ts *TagServer) SetAllAt(at ChangeMark, values []TagWrite) error {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if ts.mark != at {
		return ErrChanged
	}
	targets, err := ts.targets(values)
	if err != nil {
		return err
	}
	setAll(targets, values)
	return nil
}

func setAll(targets []target, values []TagWrite) {
	for i, t := range targets {
		t.set(0, values[i].Value.Data)
	}
}

// targets returns where the values go, or why one does not fit. ts.mu is held.
func (ts *TagServer) targets(values []TagWrite) ([]target, error) {
	targets := make([]target, len(values))
	for i, w := range values {
		tp, err := ParseTag(w.Tag)
		if err != nil {
			return nil, err
		}
		of, rest, fail := ts.find(tp.Path)
		var t target
		if fail == nil {
			t, fail = ts.resolve(of, rest, true)
		}
		if fail != nil || !t.takeBit(tp.Bit) {
			return nil, fmt.Errorf("%w: no tag %q", ethernetip.ErrInvalidOption, w.Tag)
		}
		v := w.Value
		if v.Type != t.typ || v.Handle != t.handle || v.Count < 1 || v.Count > t.avail || len(v.Data) != v.Count*t.elemSize {
			return nil, fmt.Errorf("%w: %s for tag %q", ErrType, v, w.Tag)
		}
		targets[i] = t
	}
	return targets, nil
}

// Attach registers the emulation on a server: the symbol handler, the
// Symbol (0x6B), Template (0x6C) and Program Name (0x64) objects, and class
// 0xAC, which tells a client that the tags changed (see ChangeMark).
func (ts *TagServer) Attach(s *server.Server) {
	s.HandleSymbols(ts)
	s.RegisterObject(&symbolObject{ts})
	s.RegisterObject(&templateObject{ts})
	s.RegisterObject(&programNameObject{ts})
	s.RegisterObject(&changeObject{ts})
}

// target is the part of a tag a path addresses.
type target struct {
	e        *tagEntry // that has the storage
	off      int       // octet offset in e.data
	elemSize int
	avail    int // elements from off to the end of the addressed array
	typ      cip.DataType
	handle   uint16
	tmpl     *Template // of a structure
	bit      int       // a BOOL in a wider value: its bit in the octet at off; -1 otherwise
	full     string
	name     string         // the tag the path begins with: full, or that of an alias
	dims     int            // dimensions of an array that no index took
	dimLen   [3]uint32      // their lengths, of BOOLs when bool32
	bool32   bool           // an array of BOOL, kept as DWORDs
	access   ExternalAccess // the least on the way to it
	whole    ExternalAccess // and in it: that of a structure with all its members
	constant bool
}

// takeBit goes on to a bit of an integer; bit -1 stays where it is. It
// reports whether there is such a bit.
func (t *target) takeBit(bit int) bool {
	if bit < 0 {
		return true
	}
	if t.dims > 0 || t.tmpl != nil || t.bit >= 0 || !t.typ.IsInteger() || bit >= 8*t.elemSize || t.avail < 1 {
		return false
	}
	t.off, t.bit = t.off+bit/8, bit%8
	t.typ, t.elemSize, t.avail = cip.TypeBOOL, 1, 1
	return true
}

// get returns a copy of n elements.
func (t *target) get(n int) []byte {
	if t.bit >= 0 {
		return []byte{(t.e.data[t.off] >> t.bit) & 1}
	}
	return slices.Clone(t.e.data[t.off : t.off+n*t.elemSize])
}

// set stores data at octet offset of the target.
func (t *target) set(offset int, data []byte) {
	switch {
	case t.bit >= 0 && data[0] != 0:
		t.e.data[t.off] |= 1 << t.bit
	case t.bit >= 0:
		t.e.data[t.off] &^= 1 << t.bit
	default:
		copy(t.e.data[t.off+offset:], data)
	}
}

var (
	errNoTag   = cip.Response{Status: cip.StatusPathDestinationUnknown}
	errBadPath = cip.Response{Status: cip.StatusPathSegmentError}
	errGone    = cip.Response{Status: cip.StatusDeviceStateConflict}
	errBeyond  = cip.Response{Status: cip.StatusGeneralError, Extended: []uint16{ExtAccessBeyondEnd}}
	errType    = cip.Response{Status: cip.StatusGeneralError, Extended: []uint16{ExtTypeMismatch}}
	errAccess  = cip.Response{Status: cip.StatusPrivilegeViolation}
)

// find returns the tag whose name begins path, and the rest of path. ts.mu is
// held.
func (ts *TagServer) find(path cip.Path) (*tagEntry, cip.Path, *cip.Response) {
	name, n := "", 1
	if len(path) == 0 {
		return nil, nil, &errBadPath
	}
	sym, ok := path[0].(cip.SymbolSegment)
	if ok && strings.HasPrefix(strings.ToLower(sym.Name), "program:") {
		if len(path) < 2 {
			return nil, nil, &errBadPath
		}
		name, n = sym.Name+".", 2
		sym, ok = path[1].(cip.SymbolSegment)
	}
	if !ok {
		return nil, nil, &errBadPath
	}
	e := ts.tags[strings.ToLower(name+sym.Name)]
	if e == nil {
		return nil, nil, &errNoTag
	}
	return e, path[n:], nil
}

// resolve finds what path addresses in the tag e, through aliases to the
// storage, with the access that is left on the way. What has no access is
// refused, unless the controller itself (admin) asks. ts.mu is held.
func (ts *TagServer) resolve(e *tagEntry, path cip.Path, admin bool) (target, *cip.Response) {
	named, whole, bit := e, len(path) == 0, -1
	t := target{access: AccessReadWrite, bit: -1}
	for {
		t.access, t.constant = max(t.access, e.access), t.constant || e.constant
		if t.access == AccessNone && !admin {
			return target{}, &errNoTag
		}
		if e.alias == nil {
			break
		}
		if e.alias.bit >= 0 {
			if len(path) > 0 {
				return target{}, &errBadPath // nothing is below a bit
			}
			bit = e.alias.bit
		}
		path = slices.Concat(e.alias.path, path)
		e = e.alias.of
	}
	t.e, t.elemSize, t.avail, t.full = e, e.elemSize(), e.elements(), e.fullName()
	if t.name = t.full; named != e {
		t.name = named.fullName()
	}
	if e.tmpl != nil {
		t.handle = e.tmpl.Handle
	} else {
		t.typ = e.value(0, nil).Type
	}
	dims, dimLen := e.typ.Dims(), e.dims
	tmpl := e.tmpl
	bool32 := e.tmpl == nil && e.typ.Atomic() == cip.TypeBOOL && dims > 0
	for i := 0; i < len(path); {
		// Indices of the current array.
		var idx []uint32
		for i < len(path) {
			l, ok := path[i].(cip.LogicalSegment)
			if !ok || l.Type != cip.LogicalMember {
				break
			}
			idx = append(idx, l.Value)
			i++
		}
		if len(idx) > 0 {
			if len(idx) != dims {
				return t, &errBadPath
			}
			if bool32 {
				// A BOOL array is addressed by its DWORDs: index i is bits
				// 32i to 32i+31, as Logix does (and pycomm3 and libplctag
				// expect).
				// The index is compared as the 32-bit value it is on the
				// wire: an int conversion first would make indices above
				// 0x7FFFFFFF negative on 32-bit platforms. Below words
				// (at most 2^15), it converts without loss.
				words := (dimLen[0] + 31) / 32
				if dims != 1 || idx[0] >= words {
					return t, &errBeyond
				}
				w := int(idx[0])
				t.off += w * 4
				t.avail = int(words) - w
				dims = 0
				continue
			}
			flat := uint32(0)
			for d := 0; d < dims; d++ {
				if idx[d] >= dimLen[d] {
					return t, &errBeyond
				}
				flat = flat*dimLen[d] + idx[d]
			}
			total := 1
			for d := 0; d < dims; d++ {
				total *= int(dimLen[d])
			}
			t.off += int(flat) * t.elemSize
			t.avail = total - int(flat)
			dims = 0
			continue
		}
		sym, ok := path[i].(cip.SymbolSegment)
		if !ok || tmpl == nil || dims != 0 {
			return t, &errBadPath
		}
		i++
		var m *Member
		access := AccessReadWrite
		for k := range tmpl.Members {
			if strings.EqualFold(tmpl.Members[k].Name, sym.Name) && !tmpl.Members[k].Hidden() {
				m = &tmpl.Members[k]
				if set := ts.members[tmpl.ID]; set != nil {
					access = set[k]
				}
			}
		}
		if m == nil {
			return t, &errNoTag
		}
		if t.access = max(t.access, access); t.access == AccessNone && !admin {
			return t, &errAccess
		}
		t.off += int(m.Offset)
		t.avail, t.handle, tmpl, bool32 = 1, 0, nil, false
		dims, dimLen = 0, [3]uint32{}
		switch {
		case m.Type.IsStruct():
			tmpl = ts.templates[m.Type.Template()]
			if tmpl == nil {
				return t, &errNoTag
			}
			t.typ, t.handle, t.elemSize = 0, tmpl.Handle, int(tmpl.Size)
		case m.Type.Atomic() == cip.TypeBOOL && m.Type.Dims() == 0:
			// Bit 0 to 7 of a SINT host, and up to 31 from the start of a
			// wider one (1756-PM020H, page 47), as Template.Decode reads it.
			t.off += int(m.Info / 8)
			t.typ, t.elemSize, t.bit = cip.TypeBOOL, 1, int(m.Info%8)
		default:
			t.typ, t.elemSize = m.Type.Atomic(), m.Type.Atomic().Size()
		}
		if m.Type.Dims() > 0 || (m.Info > 0 && t.bit < 0) {
			dims, dimLen[0], t.avail = 1, uint32(m.Info), int(m.Info)
			if t.typ == cip.TypeBOOL {
				t.typ, t.elemSize, bool32 = cip.TypeDWORD, 4, true
				t.avail = (int(m.Info) + 31) / 32
			}
		}
	}
	if t.tmpl = tmpl; dims > 0 {
		t.dims, t.dimLen, t.bool32 = dims, dimLen, bool32
	}
	if !t.takeBit(bit) {
		return t, &errBadPath
	}
	if t.whole = t.access; tmpl != nil {
		// 1756-PM020H, page 33: a member of less access restricts the whole.
		t.whole = max(t.whole, ts.whole[tmpl.ID])
	}
	if whole && named.alias != nil {
		// An alias of an element is that element, not the rest of the array.
		t.avail = min(t.avail, named.elements())
	}
	return t, nil
}

// left returns the access that a client has to a tag, which for an alias is
// the least on the way to the storage. ts.mu is held.
func (ts *TagServer) left(e *tagEntry) ExternalAccess {
	if e.alias == nil {
		return e.access
	}
	t, _ := ts.resolve(e, nil, true)
	return t.access
}

// readable and writable say why an originator is refused, once a target is
// resolved: a structure with a member of less access, or a constant.
func (t *target) readable() *cip.Response {
	if t.whole == AccessNone {
		return &errAccess
	}
	return nil
}

func (t *target) writable() *cip.Response {
	if t.whole != AccessReadWrite || t.constant {
		return &errAccess
	}
	return nil
}

// limit returns the largest reply data of a request.
func (ts *TagServer) limit(r *server.Request) int {
	if r.Connected {
		if r.MaxReply > 0 {
			// Within the connection's size; the reply header of a Read
			// Tag (the type) takes up to 4 octets of it.
			return max(min(ts.maxReply, r.MaxReply-4), 4)
		}
		return ts.maxReply
	}
	return ts.maxUnconn
}

// ServeSymbol implements server.SymbolHandler.
func (ts *TagServer) ServeSymbol(ctx context.Context, r *server.Request) cip.Response {
	if r.Service == cip.ServiceGetInstanceAttributeList {
		// A program-scoped tag list: Program:X, then the Symbol object.
		return ts.listTags(r)
	}
	return ts.serveTag(ctx, r, func() (target, *cip.Response) {
		e, rest, fail := ts.find(r.Path)
		if fail != nil {
			return target{}, fail
		}
		return ts.resolve(e, rest, false)
	})
}

// TagRequest is a read or a write of a tag, for [TagServer.Intercept].
type TagRequest struct {
	// Name is the full name of the tag that the request names: an alias, for one
	// that goes through it. Tag is that of the tag that has the storage. Both
	// are without index, member and bit.
	Name, Tag string
	// Service is the service, one of the tag services.
	Service cip.Service
}

// Write reports whether the request writes.
func (r TagRequest) Write() bool {
	return r.Service != cip.ServiceReadTag && r.Service != cip.ServiceReadTagFragmented
}

// Intercept sets a function that is given each read and write of a tag, to
// delay it, to refuse it, or to do something after it: serve carries the
// request out, with all its checks, and returns the answer. What f returns is
// what the client gets, and without a call of serve nothing is done. f calls
// serve at most once, and before it returns.
//
// It is called for a request that addresses something a client can see, before its
// access, type and range are checked; each request of a Multiple Service
// Packet and each fragment comes by itself. It is a handler of the request
// (see server.Object) as CheckWrite is, called without the database's lock:
// the session waits for it, other sessions do not, and server.DropReply and
// server.EndConnection can be used with ctx. When the server closed or ended the
// TCP connection, or the database was replaced, before serve is called, serve
// does nothing and answers 0x10. nil (the default) serves every request.
func (ts *TagServer) Intercept(f func(ctx context.Context, r TagRequest, serve func() cip.Response) cip.Response) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	ts.intercept = f
}

// serveTag serves the tag services. locate finds what the request addresses,
// with ts.mu held; it is asked again after a check, during which the access
// may have changed.
func (ts *TagServer) serveTag(ctx context.Context, r *server.Request, locate func() (target, *cip.Response)) cip.Response {
	var serve func(locate func() (target, *cip.Response)) cip.Response
	switch r.Service {
	case cip.ServiceReadTag, cip.ServiceReadTagFragmented:
		serve = func(locate func() (target, *cip.Response)) cip.Response { return ts.serveRead(ctx, r, locate) }
	case cip.ServiceWriteTag, cip.ServiceWriteTagFragmented, cip.ServiceReadModifyWriteTag:
		serve = func(locate func() (target, *cip.Response)) cip.Response { return ts.serveWrite(ctx, r, locate) }
	default:
		return cip.Response{Status: cip.StatusServiceNotSupported}
	}
	ts.mu.RLock()
	f, gen := ts.intercept, ts.gen
	if f == nil {
		ts.mu.RUnlock()
		return serve(locate)
	}
	t, fail := locate()
	ts.mu.RUnlock()
	if fail != nil {
		return *fail
	}
	return f(ctx, TagRequest{Name: t.name, Tag: t.full, Service: r.Service}, func() cip.Response {
		return serve(func() (target, *cip.Response) {
			if ctx.Err() != nil || ts.gen != gen {
				return target{}, &errGone
			}
			return locate()
		})
	})
}

func (ts *TagServer) serveRead(ctx context.Context, r *server.Request, locate func() (target, *cip.Response)) cip.Response {
	read := func() (target, cip.Response) {
		t, fail := locate()
		if fail == nil {
			fail = t.readable()
		}
		if fail != nil {
			return t, *fail
		}
		if ts.checkRd != nil {
			return t, cip.Response{}
		}
		return t, ts.read(t, r)
	}
	ts.mu.RLock()
	check, gen := ts.checkRd, ts.gen
	t, resp := read()
	ts.mu.RUnlock()
	if check == nil || !resp.OK() {
		return resp
	}
	if st := check(t.full); st != cip.StatusSuccess {
		return cip.Response{Status: st}
	}
	ts.mu.RLock()
	defer ts.mu.RUnlock()
	if ctx.Err() != nil || ts.gen != gen {
		// Allowed after the server closed or the request's connection ended,
		// or for a database that is gone: nothing is read.
		return cip.Response{Status: cip.StatusDeviceStateConflict}
	}
	// The data is read as it is now, after the check.
	t, fail := locate()
	if fail == nil {
		fail = t.readable()
	}
	if fail != nil {
		return *fail
	}
	return ts.read(t, r)
}

func (ts *TagServer) serveWrite(ctx context.Context, r *server.Request, locate func() (target, *cip.Response)) cip.Response {
	ts.mu.Lock()
	t, fail := locate()
	if fail == nil {
		fail = t.writable()
	}
	f, check := ts.onWrite, ts.checkWr
	var resp cip.Response
	switch {
	case fail != nil:
		resp = *fail
		ts.mu.Unlock()
	case check != nil:
		resp = ts.checkedWrite(ctx, t, r, check, locate)
	default:
		resp = ts.apply(t, r)
		ts.mu.Unlock()
	}
	if resp.OK() && f != nil {
		f(t.full)
	}
	return resp
}

// apply applies a write request to t's tag. ts.mu is held.
func (ts *TagServer) apply(t target, r *server.Request) cip.Response {
	if r.Service == cip.ServiceReadModifyWriteTag {
		return ts.readModifyWrite(t, r.Data)
	}
	return ts.write(t, r)
}

// checkedWrite asks check about the value the write would leave in t's
// tag before it takes effect: the write is applied to a copy of the tag,
// check runs without the lock on that copy's value, and a taken write is
// then applied to the tag as it is (a Read-Modify-Write to the current
// value, a write to the elements it addresses, whole). ts.mu is held on
// entry and released on return.
func (ts *TagServer) checkedWrite(ctx context.Context, t target, r *server.Request, check func(context.Context, string, Value) cip.GeneralStatus, locate func() (target, *cip.Response)) cip.Response {
	live, gen := t.e.data, ts.gen
	t.e.data = slices.Clone(live)
	resp := ts.apply(t, r)
	scratch := t.e.data
	t.e.data = live
	if !resp.OK() {
		ts.mu.Unlock()
		return resp
	}
	v := t.e.value(t.e.elements(), scratch)
	ts.mu.Unlock()
	if st := check(ctx, t.full, v); st != cip.StatusSuccess {
		return cip.Response{Status: st}
	}
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if ctx.Err() != nil || ts.gen != gen {
		// Taken after the server closed or the request's connection ended,
		// or for a database that is gone: the write does not take effect.
		return cip.Response{Status: cip.StatusDeviceStateConflict}
	}
	t, fail := locate()
	if fail == nil {
		fail = t.writable()
	}
	if fail != nil {
		return *fail
	}
	return ts.apply(t, r)
}

func appendTypeCode(b []byte, t target) []byte {
	if t.typ == 0 {
		b = binary.LittleEndian.AppendUint16(b, StructTypeCode)
		return binary.LittleEndian.AppendUint16(b, t.handle)
	}
	return binary.LittleEndian.AppendUint16(b, uint16(t.typ))
}

func (ts *TagServer) read(t target, r *server.Request) cip.Response {
	rd := cip.NewReader(r.Data)
	count := int(rd.Uint16())
	var offset int
	if r.Service == cip.ServiceReadTagFragmented {
		offset = offsetOf(rd.Uint32())
	}
	if rd.Err() != nil {
		return cip.Response{Status: cip.StatusNotEnoughData}
	}
	if count < 1 || count > t.avail {
		return errBeyond
	}
	var data []byte
	if t.bit >= 0 {
		if count != 1 {
			return errBeyond
		}
		data = t.get(1)
	} else {
		data = t.e.data[t.off : t.off+count*t.elemSize]
	}
	if offset > len(data) {
		return cip.Response{Status: cip.StatusInvalidParameter}
	}
	data = data[offset:]
	head := appendTypeCode(nil, t)
	room := ts.limit(r) - len(head)
	st := cip.StatusSuccess
	if len(data) > room {
		// A partial transfer ends on an element boundary, as Logix and
		// cpppo's server send it; cpppo's client cannot parse half an
		// element.
		if n := max(t.elemSize, 1); room >= n {
			room -= room % n
		} else {
			return cip.Response{Status: cip.StatusReplyDataTooLarge}
		}
		data, st = data[:room], cip.StatusPartialTransfer
	}
	return cip.Response{Status: st, Data: append(head, data...)}
}

func (ts *TagServer) write(t target, r *server.Request) cip.Response {
	rd := cip.NewReader(r.Data)
	typ, handle, ok := decodeType(rd)
	count := int(rd.Uint16())
	var offset int
	if r.Service == cip.ServiceWriteTagFragmented {
		offset = offsetOf(rd.Uint32())
	}
	if rd.Err() != nil {
		return cip.Response{Status: cip.StatusNotEnoughData}
	}
	data := rd.Rest()
	if !ok || typ != t.typ || (typ == 0 && handle != t.handle) {
		return errType
	}
	if count < 1 || count > t.avail {
		return errBeyond
	}
	if t.bit >= 0 {
		if count != 1 || offset != 0 {
			return errBeyond
		}
		if len(data) < 1 {
			return cip.Response{Status: cip.StatusNotEnoughData}
		}
		// Octets after the BOOL are ignored, as for the other types.
		t.set(0, data)
		return cip.Response{}
	}
	total := count * t.elemSize
	if r.Service == cip.ServiceWriteTag {
		if len(data) < total {
			return cip.Response{Status: cip.StatusNotEnoughData}
		}
		// Octets after the elements are ignored, as Logix controllers do:
		// pycomm3 1.2.16 sends each Write Tag request twice in one message,
		// and controllers accept it.
		data = data[:total]
	}
	if offset < 0 || offset > total-len(data) {
		return cip.Response{Status: cip.StatusTooMuchData}
	}
	if t.typ == cip.TypeBOOL {
		// A BOOL holds 0 or 1: a recorded Micro850 reads back 1 after a
		// write of 0xFF (testdata/captures, unknown_micro850_honeypot).
		data = slices.Clone(data)
		for i := range data {
			data[i] = min(data[i], 1)
		}
	}
	t.set(offset, data)
	return cip.Response{}
}

func (ts *TagServer) readModifyWrite(t target, data []byte) cip.Response {
	rd := cip.NewReader(data)
	n := int(rd.Uint16())
	or := rd.Bytes(n)
	and := rd.Bytes(n)
	if rd.Err() != nil || n == 0 {
		return cip.Response{Status: cip.StatusNotEnoughData}
	}
	// pycomm3 sends 8 octets of AND mask for every size: the rest is
	// ignored.
	if t.bit >= 0 || t.typ == 0 || t.elemSize < n || !t.typ.IsInteger() {
		return errType
	}
	if t.avail < 1 {
		// An array member of no elements: nothing to modify.
		return errBeyond
	}
	b := t.e.data[t.off : t.off+n]
	for i := range b {
		b[i] = (b[i] | or[i]) & and[i]
	}
	return cip.Response{}
}

// symbol attributes of the tag list.
func (ts *TagServer) appendSymbol(b []byte, inst uint32, name string, typ SymbolType, size int, dims [3]uint32, access ExternalAccess, attrs []uint16) []byte {
	b = cip.AppendUint32(b, inst)
	for _, a := range attrs {
		switch a {
		case 1:
			b, _ = cip.AppendString(b, name)
		case 2:
			b = cip.AppendUint16(b, uint16(typ))
		case 3, 5, 6:
			b = cip.AppendUint32(b, 0)
		case 7:
			// The octets of an element, 0 for an entry of the system, as
			// recorded controllers give them (testdata/captures/README.md,
			// "Tag lists and templates").
			b = cip.AppendUint16(b, uint16(min(size, math.MaxUint16)))
		case 8:
			for _, d := range dims {
				b = cip.AppendUint32(b, d)
			}
		case 10:
			b = append(b, access.wire())
		}
	}
	return b
}

// listTags answers Get Instance Attribute List of the Symbol object, in
// controller scope or, with a Program:X prefix, in program scope.
func (ts *TagServer) listTags(r *server.Request) cip.Response {
	program := ""
	path := r.Path
	if len(path) > 0 {
		if s, ok := path[0].(cip.SymbolSegment); ok {
			program = s.Name
			path = path[1:]
		}
	}
	var start uint32
	if len(path) < 1 {
		return errBadPath
	}
	if c, ok := path[0].(cip.LogicalSegment); !ok || c.Type != cip.LogicalClass || c.Value != uint32(cip.ClassSymbol) {
		return errBadPath
	}
	if len(path) > 1 {
		if in, ok := path[1].(cip.LogicalSegment); ok && in.Type == cip.LogicalInstance {
			start = in.Value
		}
	}
	rd := cip.NewReader(r.Data)
	n := int(rd.Uint16())
	if rd.Err() != nil || n == 0 || n > 16 || n > rd.Len()/2 {
		return cip.Response{Status: cip.StatusNotEnoughData}
	}
	attrs := make([]uint16, n)
	for i := range attrs {
		attrs[i] = rd.Uint16()
		switch attrs[i] {
		case 1, 2, 3, 5, 6, 7, 8, 10:
		default:
			return cip.Response{Status: cip.StatusAttributeNotSupported}
		}
	}
	ts.mu.RLock()
	defer ts.mu.RUnlock()
	type sym struct {
		inst   uint32
		name   string
		typ    SymbolType
		size   int
		dims   [3]uint32
		access ExternalAccess
	}
	var syms []sym
	if program == "" {
		for inst, p := range ts.progNames {
			syms = append(syms, sym{inst, p, 0x1068, 0, [3]uint32{}, AccessReadWrite})
		}
	} else if _, ok := ts.programs[strings.ToLower(program)]; !ok {
		return errNoTag
	}
	for _, e := range ts.tags {
		if access := ts.left(e); strings.EqualFold(e.program, program) && access != AccessNone {
			typ := e.typ
			if e.tmpl == nil && typ.Atomic() == cip.TypeBOOL && typ.Dims() > 0 {
				// Logix lists a BOOL array as a DWORD array, its
				// dimension in bits.
				typ = NewAtomicType(cip.TypeDWORD, typ.Dims(), 0)
			}
			syms = append(syms, sym{e.inst, e.name, typ, e.elemSize(), e.dims, access})
		}
	}
	sort.Slice(syms, func(i, j int) bool { return syms[i].inst < syms[j].inst })
	var out []byte
	limit := ts.limit(r)
	for _, s := range syms {
		if s.inst < start {
			continue
		}
		next := ts.appendSymbol(nil, s.inst, s.name, s.typ, s.size, s.dims, s.access, attrs)
		if len(out)+len(next) > limit {
			if len(out) == 0 {
				return cip.Response{Status: cip.StatusReplyDataTooLarge}
			}
			return cip.Response{Status: cip.StatusPartialTransfer, Data: out}
		}
		out = append(out, next...)
	}
	return cip.Response{Data: out}
}

// symbolObject is the Symbol object: the tag list, and tag services by
// instance (revision 21 and later of Logix firmware).
type symbolObject struct{ ts *TagServer }

func (o *symbolObject) Class() cip.Class { return cip.ClassSymbol }

func (o *symbolObject) ServeCIP(ctx context.Context, r *server.Request) cip.Response {
	if r.Service == cip.ServiceGetInstanceAttributeList {
		return o.ts.listTags(r)
	}
	o.ts.mu.RLock()
	e := o.ts.byInst[r.Instance]
	o.ts.mu.RUnlock()
	if e == nil {
		return errNoTag
	}
	return o.ts.serveTag(ctx, r, func() (target, *cip.Response) {
		e := o.ts.byInst[r.Instance] // of the database as it is now
		if e == nil {
			return target{}, &errNoTag
		}
		return o.ts.resolve(e, r.Rest, false)
	})
}

// templateObject is the Template object.
type templateObject struct{ ts *TagServer }

func (o *templateObject) Class() cip.Class { return cip.ClassTemplate }

func (o *templateObject) ServeCIP(_ context.Context, r *server.Request) cip.Response {
	inst := r.Instance
	if inst > 0xFFFF {
		return errNoTag
	}
	o.ts.mu.RLock()
	t := o.ts.templates[uint16(inst)]
	o.ts.mu.RUnlock()
	if t == nil {
		return errNoTag
	}
	def := t.definition()
	words := definitionWords(len(def))
	switch r.Service {
	case cip.ServiceGetAttributeList:
		rd := cip.NewReader(r.Data)
		n := rd.Uint16()
		if rd.Err() != nil || n == 0 || int(n) > rd.Len()/2 {
			return cip.Response{Status: cip.StatusNotEnoughData}
		}
		out := cip.AppendUint16(nil, n)
		st := cip.StatusSuccess
		for range n {
			id := rd.Uint16()
			out = cip.AppendUint16(out, id)
			switch id {
			case 1:
				out = cip.AppendUint16(cip.AppendUint16(out, 0), t.Handle)
			case 2:
				out = cip.AppendUint16(cip.AppendUint16(out, 0), t.memberCount())
			case 4:
				out = cip.AppendUint32(cip.AppendUint16(out, 0), words)
			case 5:
				out = cip.AppendUint32(cip.AppendUint16(out, 0), t.Size)
			default:
				out = cip.AppendUint16(out, uint16(cip.StatusAttributeNotSupported))
				st = cip.StatusAttributeListError
			}
			if len(out) > o.ts.limit(r) {
				// A list that repeats attributes: up to 4 times the
				// request.
				return cip.Response{Status: cip.StatusReplyDataTooLarge}
			}
		}
		return cip.Response{Status: st, Data: out}
	case cip.ServiceReadTemplate:
		rd := cip.NewReader(r.Data)
		off := offsetOf(rd.Uint32())
		n := int(rd.Uint16())
		if rd.Err() != nil {
			return cip.Response{Status: cip.StatusNotEnoughData}
		}
		// The definition is padded to words×4 − 23 octets. A request may
		// ask for more than is left (it gets the rest); one starting at
		// or beyond the end is refused, so that a client looping until
		// it has its computed size stops.
		total := definitionLen(words)
		if off >= total {
			return cip.Response{Status: cip.StatusInvalidParameter}
		}
		full := make([]byte, total)
		copy(full, def)
		data := full[off:min(off+n, total)]
		st := cip.StatusSuccess
		if lim := o.ts.limit(r); len(data) > lim {
			data, st = data[:lim-lim%4], cip.StatusPartialTransfer
		}
		return cip.Response{Status: st, Data: data}
	default:
		return cip.Response{Status: cip.StatusServiceNotSupported}
	}
}

// programNameObject is the Program Name object (0x64).
type programNameObject struct{ ts *TagServer }

func (o *programNameObject) Class() cip.Class { return cip.ClassProgramName }

func (o *programNameObject) ServeCIP(_ context.Context, r *server.Request) cip.Response {
	if r.Instance != 1 {
		return errNoTag
	}
	if r.Service != cip.ServiceGetAttributesAll {
		return cip.Response{Status: cip.StatusServiceNotSupported}
	}
	o.ts.mu.RLock()
	defer o.ts.mu.RUnlock()
	b, _ := cip.AppendString(nil, o.ts.programName)
	return cip.Response{Data: b}
}

// changeObject is class 0xAC, whose instance 1 tells a client that the tags
// changed.
type changeObject struct{ ts *TagServer }

func (o *changeObject) Class() cip.Class { return classChange }

func (o *changeObject) ServeCIP(_ context.Context, r *server.Request) cip.Response {
	if r.Instance != 1 {
		return errNoTag
	}
	if r.Service != cip.ServiceGetAttributeList {
		return cip.Response{Status: cip.StatusServiceNotSupported}
	}
	rd := cip.NewReader(r.Data)
	n := rd.Uint16()
	if rd.Err() != nil || n == 0 || int(n) > rd.Len()/2 {
		return cip.Response{Status: cip.StatusNotEnoughData}
	}
	m := o.ts.ChangeMark()
	out := cip.AppendUint16(nil, n)
	st := cip.StatusSuccess
	for range n {
		id := rd.Uint16()
		out = cip.AppendUint16(out, id)
		switch id {
		case 1:
			out = cip.AppendUint16(cip.AppendUint16(out, 0), m.Attr1)
		case 2:
			out = cip.AppendUint16(cip.AppendUint16(out, 0), m.Attr2)
		case 3:
			out = cip.AppendUint32(cip.AppendUint16(out, 0), m.Attr3)
		case 4:
			out = cip.AppendUint32(cip.AppendUint16(out, 0), m.Attr4)
		case 10:
			out = cip.AppendUint32(cip.AppendUint16(out, 0), m.Attr10)
		default:
			// Controllers have more (5, 7 and 9 in the recordings), whose
			// meaning no source gives.
			out = cip.AppendUint16(out, uint16(cip.StatusAttributeNotSupported))
			st = cip.StatusAttributeListError
		}
		if len(out) > o.ts.limit(r) {
			return cip.Response{Status: cip.StatusReplyDataTooLarge}
		}
	}
	return cip.Response{Status: st, Data: out}
}
