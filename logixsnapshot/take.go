// SPDX-License-Identifier: MIT

package logixsnapshot

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/client"
	"github.com/otfabric/go-ethernetip/l5x"
	"github.com/otfabric/go-ethernetip/logix"
	"github.com/otfabric/go-ethernetip/logixproject"
)

// Outcomes of a [TagProject] beside those of a comparison.
const (
	outcomeExcluded    = "excluded"
	outcomeNotDeclared = "not-declared"
)

// Options say what [Take] reads.
type Options struct {
	// Tags are the names, as [logix.ParseTag] takes them but for bits: a tag,
	// a tag of a program, an element or a member. At least one, each once.
	Tags []string
	// Project is compared with the controller, when it is not nil, and noted in
	// the snapshot. The outcome of the comparison does not change what is read;
	// a request of the comparison that the controller refuses, such as that of
	// a template which no tag of the snapshot needs, is an error of Take.
	Project *l5x.Project
	// Client are options for the client of the controller, such as
	// [logix.WithMaxData].
	Client []logix.ClientOption
}

// Take reads the tags from the controller that d speaks to. It reads the
// identity, the tag lists, the templates and the values, and sends no write.
//
// A tag that cannot be read has the reason in its place and holds back no
// other ([Value.Unreadable]). An error is for the snapshot as a whole, and then
// there is none: a request without an answer, a limit, or an error that matches
// [logix.ErrChanged] when the tags of the controller, its identity or the
// connection changed meanwhile.
//
// That the connection was opened again is seen only when d has the methods
// Session and LocalAddr of a [client.Client]. A [client.Conn] ends with its
// session. Any other d can connect again unseen.
//
// A structure is read in one request where 1756-PM020H allows that, and
// otherwise member by member: a predefined or Add-On type, one that contains
// such a type, and one with a member without external access. The values are
// not of one instant, and those of a structure need not be either.
func Take(ctx context.Context, d client.Doer, opts Options) (*Snapshot, error) {
	s, err := take(ctx, d, opts, newClock())
	if err != nil {
		return nil, fmt.Errorf("logixsnapshot: %w", err)
	}
	return s, nil
}

func take(ctx context.Context, d client.Doer, opts Options, clock clock) (*Snapshot, error) {
	if d == nil || len(opts.Tags) == 0 {
		return nil, fmt.Errorf("%w: %d tags of a controller", ethernetip.ErrInvalidOption, len(opts.Tags))
	}
	if len(opts.Tags) > MaxTags {
		return nil, fmt.Errorf("%w: %d tags", ErrLimit, len(opts.Tags))
	}
	c := &collector{d: d, clock: clock, opts: opts.Client, lists: map[string]*list{}, structures: map[uint16]*structure{}, named: map[string]*structure{}}
	var wanted []*wantedTag
	for _, name := range opts.Tags {
		p, err := logix.ParseTag(name)
		if err == nil && p.Bit >= 0 {
			err = errors.New("a bit: take the tag it is in")
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %q: %w", ethernetip.ErrInvalidOption, name, err)
		}
		w := &wantedTag{given: name, path: p.Path, tag: Tag{Name: nameOf(p.Path)}}
		if len(w.tag.Name) > maxName || strings.ContainsFunc(w.tag.Name, func(r rune) bool { return r < 0x20 || r > 0x7E }) {
			return nil, fmt.Errorf("%w: %.80q: a name that no tag has", ethernetip.ErrInvalidOption, name)
		}
		wanted = append(wanted, w)
	}
	// By name before anything is asked: what is found first does not depend on
	// the order in which the caller named them.
	slices.SortFunc(wanted, func(a, b *wantedTag) int { return strings.Compare(fold(a.tag.Name), fold(b.tag.Name)) })
	for i := range wanted[1:] {
		if a, b := wanted[i], wanted[i+1]; fold(a.tag.Name) == fold(b.tag.Name) {
			return nil, fmt.Errorf("%w: %q is named twice", ethernetip.ErrInvalidOption, b.given)
		}
	}
	var err error
	if c.lc, err = logix.New(d, append(slices.Clone(opts.Client), logix.WithExternalAccess())...); err != nil {
		return nil, err
	}
	s := &Snapshot{Started: clock.now()}
	// The identity is read on the connection that everything else is read on.
	// A client that was not connected opens it for the first request.
	link := linkOf(d)
	for try := 0; ; try++ {
		if s.Controller, err = c.identity(ctx); err != nil {
			return nil, err
		}
		now := linkOf(d)
		if now == link {
			break
		}
		if try == 2 {
			return nil, fmt.Errorf("%w: the connection was opened again and again", logix.ErrChanged)
		}
		link = now
	}
	before, markErr := c.lc.ReadChangeMark(ctx)
	if markErr != nil && !errors.Is(markErr, logix.ErrNoChangeMark) {
		return nil, markErr
	}
	s.ChangesTold = markErr == nil && !before.Locked
	var report *logixproject.Report
	if opts.Project != nil {
		s.Project = &Project{Fingerprint: logixproject.Fingerprint(opts.Project), Complete: opts.Project.Complete()}
		if report, err = logixproject.CompareController(ctx, c.lc, opts.Project); err != nil {
			return nil, err
		}
	}
	for _, w := range wanted {
		if err := c.find(ctx, w); err != nil {
			return nil, err
		}
		w.tag.From, w.tag.To = s.Started, clock.later()
	}
	for _, w := range wanted {
		if report != nil {
			w.tag.Project = projectOf(report, w.base)
		}
	}
	if err := c.read(ctx, wanted); err != nil {
		return nil, err
	}
	if err := c.unchanged(ctx, s, before, markErr == nil, link); err != nil {
		return nil, err
	}
	s.Finished = clock.later()
	if s.Types, err = c.types(wanted); err != nil {
		return nil, err
	}
	for _, w := range wanted {
		s.Tags = append(s.Tags, w.tag)
	}
	// What Take returns can be written.
	if err := s.valid(); err != nil {
		return nil, err
	}
	return s, nil
}

// clock gives the times of one snapshot. The clock of the computer can be set
// while the tags are read, back as well as forward: it is read once, and what
// passed since is measured by one that nobody can set.
type clock struct {
	started time.Time            // by the clock of the computer
	passed  func() time.Duration // since then; never less than before
}

func newClock() clock {
	t := time.Now()
	return clock{t.Round(0).UTC(), func() time.Duration { return time.Since(t) }}
}

// now is the time in the resolution of the file.
func (c clock) now() time.Time { return inFile(c.started.Add(c.passed())) }

// later is now rounded up: a time after what just ended.
func (c clock) later() time.Time {
	return inFile(c.started.Add(c.passed() + time.Microsecond - 1))
}

// nameOf writes the name of a path in the one form that the file has.
func nameOf(p cip.Path) string {
	var b strings.Builder
	open := false
	for i, s := range p {
		switch s := s.(type) {
		case cip.SymbolSegment:
			if i > 0 {
				b.WriteString(".")
			}
			b.WriteString(s.Name)
		case cip.LogicalSegment:
			if open {
				b.WriteString(",")
			} else {
				b.WriteString("[")
			}
			b.WriteString(strconv.FormatUint(uint64(s.Value), 10))
			next := i+1 < len(p)
			if next {
				_, next = p[i+1].(cip.LogicalSegment)
			}
			if open = next; !open {
				b.WriteString("]")
			}
		}
	}
	return b.String()
}

// nameAfter is what a path adds to the name of a tag.
func nameAfter(rest cip.Path) string {
	s := nameOf(rest)
	if s != "" && s[0] != '[' {
		return "." + s
	}
	return s
}

// linkOf names the connection that a doer has now. A client that connected
// again has another session or another port. A Class 3 connection has neither
// here: it does not outlive its session.
func linkOf(d client.Doer) string {
	s := ""
	if x, ok := d.(interface{ Session() uint32 }); ok {
		s = strconv.FormatUint(uint64(x.Session()), 10)
	}
	if x, ok := d.(interface{ LocalAddr() net.Addr }); ok {
		if a := x.LocalAddr(); a != nil {
			s += " " + a.String()
		}
	}
	return s
}

// unchanged fails with logix.ErrChanged when the controller is not the one it
// was when the collection began.
func (c *collector) unchanged(ctx context.Context, s *Snapshot, before logix.ChangeMark, told bool, link string) error {
	switch after, err := c.lc.ReadChangeMark(ctx); {
	case errors.Is(err, logix.ErrNoChangeMark):
		if told {
			return fmt.Errorf("%w: it does not tell any more: %w", logix.ErrChanged, err)
		}
	case err != nil:
		return err
	case !told:
		// So it may be when a download ended meanwhile ([logix.ErrNoChangeMark]).
		return fmt.Errorf("%w, or may have: it did not tell before, and does now", logix.ErrChanged)
	case after != before:
		return fmt.Errorf("while they were read: %w", logix.ErrChanged)
	}
	id, err := c.identity(ctx)
	if err != nil {
		return err
	}
	if (id == nil) != (s.Controller == nil) || id != nil && *id != *s.Controller {
		return fmt.Errorf("%w: another identity than before", logix.ErrChanged)
	}
	if linkOf(c.d) != link {
		return fmt.Errorf("%w, or may have: the connection was opened again", logix.ErrChanged)
	}
	return nil
}

// refusal returns the answer of the controller when err is one, nil when the
// request did not get there or came back without an answer of it.
func refusal(err error) *Unreadable {
	var ce *ethernetip.CIPError
	if !errors.As(err, &ce) || errors.Is(err, ethernetip.ErrProtocol) {
		return nil
	}
	switch ce.Status {
	case cip.StatusSuccess, cip.StatusConnectionFailure, cip.StatusConnectionLost, cip.StatusInvalidReply:
		return nil // said by a device on the way
	default:
	}
	u := &Unreadable{Code: CodeRefused, Status: uint8(ce.Status)}
	if len(ce.Extended) > 0 {
		u.Extended = ce.Extended[0]
	}
	return u
}

// collector reads tags for one snapshot.
type collector struct {
	d     client.Doer
	clock clock
	opts  []logix.ClientOption
	lc    *logix.Client

	lists      map[string]*list
	structures map[uint16]*structure
	named      map[string]*structure
	members    int
	values     int
}

// identity reads the Identity object; nil when the device refuses.
func (c *collector) identity(ctx context.Context) (*Controller, error) {
	resp, err := c.d.Do(ctx, cip.Request{Service: cip.ServiceGetAttributesAll, Path: cip.ObjectPath(cip.ClassIdentity, 1)})
	if err != nil {
		if refusal(err) != nil {
			return nil, nil
		}
		return nil, err
	}
	id, err := cip.DecodeIdentity(resp.Data)
	if err != nil {
		return nil, fmt.Errorf("%w: identity: %w", ethernetip.ErrProtocol, err)
	}
	return &Controller{Vendor: id.VendorID, DeviceType: uint16(id.DeviceType), ProductCode: id.ProductCode,
		Major: id.Revision.Major, Minor: id.Revision.Minor, Serial: id.SerialNumber, Name: escape([]byte(id.ProductName))}, nil
}

// list is the tag list of a scope, by name in lower case, or why there is
// none.
type list struct {
	tags  map[string]*logix.Tag
	twice map[string]bool // names that are there more than once
	bad   *Unreadable
}

// list reads the tags of the controller ("") or of a program.
func (c *collector) list(ctx context.Context, program string) (*list, error) {
	key := fold(program)
	if l := c.lists[key]; l != nil {
		return l, nil
	}
	l := &list{tags: map[string]*logix.Tag{}, twice: map[string]bool{}}
	c.lists[key] = l
	if program != "" {
		// A program that is not there is no refusal.
		all, err := c.list(ctx, "")
		if err != nil {
			return nil, err
		}
		switch t := all.tags[key]; {
		case t != nil:
			program = t.Name // its tags are named as the controller names it
		case all.bad == nil:
			return l, nil
		}
	}
	tags, err := c.lc.ListTags(ctx, program)
	if refusal(err) != nil {
		// Older firmware may not know the attribute of the external access.
		var plain *logix.Client
		if plain, err = logix.New(c.d, c.opts...); err != nil {
			return nil, err
		}
		tags, err = plain.ListTags(ctx, program)
	}
	if err != nil {
		if l.bad = refusal(err); l.bad == nil {
			return nil, err
		}
		return l, nil
	}
	for i := range tags {
		k := fold(tags[i].Name)
		if l.tags[k] != nil {
			l.twice[k] = true
		}
		l.tags[k] = &tags[i]
	}
	return l, nil
}

// node is a type of the controller.
type node struct {
	name string       // in the file
	atom cip.DataType // 0 for a structure and STRING
	st   *structure   // nil for an atomic type and STRING
}

func (n *node) size() int {
	switch {
	case n.st != nil:
		return n.st.size
	case n.atom != 0:
		return n.atom.Size()
	default:
		return logix.StringSize
	}
}

// structure is a template that has a form.
type structure struct {
	name   string
	handle uint16
	size   int
	fields []field
	// whole says that every octet of the value has one meaning, so that it may
	// be taken apart by the offsets.
	whole  bool
	bad    *Unreadable
	height int // how deep structures are nested in it, itself included
	values int // see node.values
}

type field struct {
	name string
	node node
	n    int // elements, 0 for a single value
	off  int
	bit  int // of a BOOL, -1 otherwise
}

func (f *field) octets() int64 {
	switch {
	case f.node.atom == cip.TypeBOOL && f.n > 0:
		return int64(f.n / 8)
	case f.n > 0:
		return int64(f.n) * int64(f.node.size())
	default:
		return int64(f.node.size())
	}
}

func unreadable(code string) *Unreadable { return &Unreadable{Code: code} }

// typeOf returns the type of a symbol or member without its dimensions.
func (c *collector) typeOf(ctx context.Context, t logix.SymbolType, array bool) (node, *Unreadable, error) {
	if !t.IsStruct() {
		a := t.Atomic()
		if array && a == cip.TypeDWORD {
			a = cip.TypeBOOL // page 49 of 1756-PM020H
		} else if array && a == cip.TypeBOOL {
			return node{}, unreadable(CodeType), nil
		}
		name, ok := atomName(a)
		if !ok {
			return node{}, unreadable(CodeType), nil
		}
		return node{name: name, atom: a}, nil, nil
	}
	if t.Template() == logix.StringTemplate().ID {
		return node{name: typeString}, nil, nil
	}
	st, err := c.structure(ctx, t.Template())
	if err != nil {
		return node{}, nil, err
	}
	return node{name: st.name, st: st}, st.bad, nil
}

// structure reads a template once. One that has no form is kept with the
// reason.
func (c *collector) structure(ctx context.Context, id uint16) (*structure, error) {
	if st := c.structures[id]; st != nil {
		return st, nil
	}
	st := &structure{bad: unreadable(CodeType)} // while its members are looked at: it is in itself
	c.structures[id] = st
	t, err := c.lc.Template(ctx, id)
	if err != nil {
		if u := refusal(err); u != nil {
			st.bad = u
			return st, nil
		}
		if errors.Is(err, ethernetip.ErrProtocol) {
			return st, nil
		}
		return nil, err
	}
	name := escape([]byte(t.Name))
	if name != t.Name || taken(name) || t.Size == 0 || t.Size > MaxFile {
		return st, nil
	}
	if c.members += len(t.Members); c.members > MaxMembers || len(c.structures) > MaxTypes {
		return nil, fmt.Errorf("%w: %d types with %d members", ErrLimit, len(c.structures), c.members)
	}
	st.name, st.handle, st.size = name, t.Handle, int(t.Size)
	st.height = 1
	seen := map[string]bool{}
	for _, m := range t.Members {
		if m.Hidden() {
			continue
		}
		f := field{name: m.Name, bit: -1, off: int(min(int64(m.Offset), MaxFile))}
		array := m.Type.Dims() > 0
		if !array && m.Info > 0 && (m.Type.IsStruct() || m.Type.Atomic() != cip.TypeBOOL) {
			array = true // the info word is a length
		}
		if array {
			f.n = int(m.Info)
		}
		var bad *Unreadable
		if f.node, bad, err = c.typeOf(ctx, m.Type, array); err != nil {
			return nil, err
		}
		if array && f.node.atom == cip.TypeBOOL {
			f.n *= 32 // the length counts DWORDs here
		}
		if bad != nil || !isName(m.Name) || seen[fold(m.Name)] || m.Type.Dims() > 1 || array && f.n == 0 {
			return st, nil
		}
		if !array && f.node.atom == cip.TypeBOOL {
			f.bit = int(m.Info)
		}
		if f.node.st != nil {
			// It counts for itself, whatever it was reached through.
			if st.height = max(st.height, f.node.st.height+1); st.height > maxNesting {
				return st, nil
			}
		}
		seen[fold(m.Name)] = true
		st.fields = append(st.fields, f)
	}
	if other := c.named[fold(name)]; other != nil && !sameFields(st, other) {
		return st, nil // two structures of one name
	} else if other == nil {
		c.named[fold(name)] = st
	} else {
		st.name = other.name // it may be in another case
	}
	st.whole, st.bad = layoutClear(t, st), nil
	return st, nil
}

func sameFields(a, b *structure) bool {
	return slices.EqualFunc(a.fields, b.fields, func(x, y field) bool { return x.name == y.name && x.node.name == y.node.name && x.n == y.n })
}

// layoutClear reports whether each member of a template has a place of its
// own: inside the structure, over no other member, and a BOOL in a bit of a
// hidden SINT (1756-PM020H, page 49). [logix.Bind] has the same rule.
func layoutClear(t *logix.Template, st *structure) bool {
	type span struct{ from, to int }
	var spans []span
	hosts, bits := map[int]bool{}, map[[2]int]bool{}
	for _, m := range t.Members {
		if !m.Hidden() {
			continue
		}
		if m.Type.IsStruct() || m.Type.Atomic() != cip.TypeSINT || m.Type.Dims() > 0 || m.Info != 0 || int64(m.Offset) >= int64(st.size) {
			return false
		}
		hosts[int(m.Offset)] = true
		spans = append(spans, span{int(m.Offset), int(m.Offset) + 1})
	}
	for i := range st.fields {
		f := &st.fields[i]
		if f.node.st != nil && !f.node.st.whole {
			return false
		}
		if f.bit >= 0 {
			if f.bit > 7 || !hosts[f.off] || bits[[2]int{f.off, f.bit}] {
				return false
			}
			bits[[2]int{f.off, f.bit}] = true
			continue
		}
		if f.n > MaxFile || int64(f.off)+f.octets() > MaxFile {
			return false
		}
		spans = append(spans, span{f.off, f.off + int(f.octets())})
	}
	slices.SortFunc(spans, func(a, b span) int { return a.from - b.from })
	end := 0
	for _, x := range spans {
		if x.from < end || x.to > st.size {
			return false
		}
		end = x.to
	}
	return true
}

// wantedTag is a tag on its way into the snapshot.
type wantedTag struct {
	given string
	path  cip.Path
	tag   Tag
	base  string // the tag that the name begins with
	node  node
	// whole says that the manual allows the value as a whole.
	whole bool
}

// find fills in the name, type and access of a tag, or why it has none.
func (c *collector) find(ctx context.Context, w *wantedTag) error {
	program, path := "", w.path
	first, _ := path[0].(cip.SymbolSegment)
	w.base = first.Name
	if strings.HasPrefix(fold(first.Name), "program:") && len(path) > 1 {
		program = first.Name
		first, _ = path[1].(cip.SymbolSegment)
		w.base, path = program+"."+first.Name, path[1:]
	}
	l, err := c.list(ctx, program)
	if err != nil {
		return err
	}
	rest := path[1:] // what of the name was not looked at yet
	bad := func(u *Unreadable) error {
		// The rest of the name stays as the caller wrote it.
		w.tag.Name += nameAfter(rest)
		w.tag.Dims, w.tag.Value = nil, Value{Unreadable: u}
		return nil
	}
	w.tag.Name = w.base
	if l.bad != nil {
		return bad(l.bad)
	}
	t := l.tags[fold(w.base)]
	if t == nil {
		return bad(unreadable(CodeNotListed))
	}
	if l.twice[fold(w.base)] {
		return bad(unreadable(CodeType))
	}
	w.base, w.tag.Name, w.tag.Access = t.Name, t.Name, t.Access
	kind, err := c.lc.Kind(ctx, *t)
	switch u := refusal(err); {
	case u != nil:
		return bad(u)
	case errors.Is(err, ethernetip.ErrProtocol):
		return bad(unreadable(CodeType)) // a template that cannot be decoded
	case err != nil:
		return err
	case kind == logix.KindSystem || kind == logix.KindProgram:
		return bad(unreadable(CodeSystem))
	}
	w.whole = kind == logix.KindStruct
	dims := t.Dims[:t.Type.Dims()]
	n, u, err := c.typeOf(ctx, t.Type, len(dims) > 0)
	if err != nil {
		return err
	}
	if u != nil {
		return bad(u)
	}
	for _, d := range dims {
		if d == 0 || d > maxNumber {
			return bad(unreadable(CodeSize))
		}
		w.tag.Dims = append(w.tag.Dims, int(d))
	}
	// Then along the name.
	for len(rest) > 0 {
		if s, ok := rest[0].(cip.SymbolSegment); ok {
			if n.st == nil || w.tag.Dims != nil {
				return bad(unreadable(CodeNoMember))
			}
			i := slices.IndexFunc(n.st.fields, func(f field) bool { return fold(f.name) == fold(s.Name) })
			if i < 0 {
				return bad(unreadable(CodeNoMember))
			}
			f := n.st.fields[i]
			w.tag.Name += "." + f.name
			if n = f.node; f.n > 0 {
				w.tag.Dims = []int{f.n}
			}
			rest = rest[1:]
			continue
		}
		if len(rest) < len(w.tag.Dims) || len(w.tag.Dims) == 0 {
			return bad(unreadable(CodeNoMember))
		}
		if n.atom == cip.TypeBOOL {
			return fmt.Errorf("%w: %q is in an array of BOOL, which is read in words: take the array", ethernetip.ErrInvalidOption, w.given)
		}
		index := make([]string, len(w.tag.Dims))
		for i, d := range w.tag.Dims {
			s, ok := rest[i].(cip.LogicalSegment)
			if !ok || int64(s.Value) >= int64(d) {
				return bad(unreadable(CodeNoMember))
			}
			index[i] = strconv.FormatUint(uint64(s.Value), 10)
		}
		w.tag.Name += "[" + strings.Join(index, ",") + "]"
		rest, w.tag.Dims = rest[len(index):], nil
	}
	w.node, w.tag.Type = n, n.name
	return nil
}

// projectOf looks a tag up in the comparison with the project.
func projectOf(r *logixproject.Report, name string) *TagProject {
	d, ok := r.Declaration(logixproject.DeclaredTag, name)
	if !ok {
		return &TagProject{Outcome: outcomeNotDeclared}
	}
	codes, seen := map[string]bool{}, map[*logixproject.Declaration]bool{}
	var walk func(*logixproject.Declaration)
	walk = func(d *logixproject.Declaration) {
		if seen[d] {
			return
		}
		seen[d] = true
		for i := range d.Reasons {
			codes[d.Reasons[i].Code] = true
		}
		for _, n := range d.Needs {
			walk(n)
		}
	}
	walk(d)
	p := &TagProject{Outcome: d.Outcome.String()}
	for code := range codes {
		p.Codes = append(p.Codes, code)
	}
	slices.Sort(p.Codes)
	return p
}
