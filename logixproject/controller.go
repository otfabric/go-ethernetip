// SPDX-License-Identifier: MIT

package logixproject

import (
	"context"
	"errors"
	"fmt"
	"strings"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/internal/held"
	"github.com/otfabric/go-ethernetip/l5x"
	"github.com/otfabric/go-ethernetip/logix"
)

// CompareController reports whether a controller has the programs, tags and
// data types that required declares, by its tag list and templates
// (1756-PM020H). It only reads. Give a client made with
// [logix.WithExternalAccess]: without it the access of every tag is
// Indeterminate.
//
// A controller does not tell everything a project declares, and what it does
// not tell is [Indeterminate]: whether a tag is a constant, a parameter or
// produced or consumed, what an alias stands for, the external access of a
// member, and a tag without external access, which is not in the list. So a
// project is hardly ever Compatible as a whole; [Report.OutcomeAccepting]
// gives the outcome for a caller who answers for some of these.
//
// Nor does a controller tell that a tag which the project declares as a base
// tag is an alias there, and the offsets that it gives are in no project: a
// binding ([logix.Bind]) checks those.
//
// The tag list and the templates that the client holds are dropped first. It
// fails with [logix.ErrChanged] when the controller's tags changed meanwhile.
func CompareController(ctx context.Context, lc *logix.Client, required *l5x.Project) (*Report, error) {
	lc.Refresh()
	before, markErr := lc.ReadChangeMark(ctx)
	if markErr != nil && !errors.Is(markErr, logix.ErrNoChangeMark) {
		return nil, fmt.Errorf("logixproject: %w", markErr)
	}
	c := &controller{
		lc: lc, p: required, listed: map[string]*logix.BrowsedTag{},
		types: map[string]*Declaration{}, seen: map[seenType]bool{},
	}
	r, err := c.compare(ctx)
	if err != nil {
		return nil, fmt.Errorf("logixproject: %w", err)
	}
	whole := &Declaration{Kind: DeclaredController}
	if markErr == nil {
		after, err := lc.ReadChangeMark(ctx)
		if err != nil {
			return nil, fmt.Errorf("logixproject: %w", err)
		}
		if after != before {
			return nil, fmt.Errorf("logixproject: during the comparison: %w", logix.ErrChanged)
		}
		if after.Locked {
			whole.add(Indeterminate, CodeChange, "the controller is locked, and does not tell whether its tags changed during the comparison")
		}
	} else {
		whole.add(Indeterminate, CodeChange, "the controller does not tell whether its tags changed during the comparison")
	}
	r.Declarations = append([]*Declaration{whole}, r.Declarations...)
	return r.finish(), nil
}

// controller compares what a controller says with project p.
type controller struct {
	lc     *logix.Client
	p      *l5x.Project
	listed map[string]*logix.BrowsedTag
	types  map[string]*Declaration
	seen   map[seenType]bool
}

// seenType is a data type of the project beside a template of the controller.
type seenType struct {
	name     string
	template uint16
}

type todoTag struct {
	d       *Declaration
	program string
	tag     *l5x.Tag
}

// listingDocumented reports whether it is known what a controller lists for a
// tag. For an alias and for a parameter it is not: whatever is listed, or
// not, no difference is certain.
func listingDocumented(t *l5x.Tag) bool {
	return t.Kind != l5x.TagAlias && (t.Usage == l5x.UsageNone || t.Usage == l5x.UsageLocal)
}

func (c *controller) compare(ctx context.Context) (*Report, error) {
	tags, err := c.lc.Browse(ctx)
	if err != nil {
		return nil, err
	}
	for i := range tags {
		key := lower(tags[i].Name)
		if c.listed[key] != nil {
			return nil, fmt.Errorf("%w: the controller lists %q twice", ethernetip.ErrProtocol, tags[i].Name)
		}
		c.listed[key] = &tags[i]
	}
	var rest []*Declaration
	for i := range c.p.Excluded {
		rest = append(rest, excluded(&c.p.Excluded[i]))
	}
	var todo []todoTag
	scope := func(program string, tags []l5x.Tag) {
		for i := range tags {
			d := &Declaration{Kind: DeclaredTag, Name: fullName(program, tags[i].Name)}
			rest = append(rest, d)
			todo = append(todo, todoTag{d, program, &tags[i]})
		}
	}
	scope("", c.p.Tags)
	for i := range c.p.Programs {
		pr := &c.p.Programs[i]
		d := &Declaration{Kind: DeclaredProgram, Name: fullName(pr.Name, "")}
		if t := c.listed[lower(d.Name)]; t == nil || t.Kind != logix.KindProgram {
			d.add(Incompatible, CodeMissing, "the controller does not list the program")
		}
		rest = append(rest, d)
		scope(pr.Name, pr.Tags)
	}
	// First the tags whose listing is documented: what they show of a type is
	// certain, and what only the others show is not.
	for _, certain := range []bool{true, false} {
		for _, x := range todo {
			if listingDocumented(x.tag) != certain {
				continue
			}
			if err := c.tag(ctx, x.d, x.program, x.tag); err != nil {
				return nil, err
			}
		}
	}
	// A template is only found through a tag that has it.
	seen := map[string]bool{}
	for t := range c.seen {
		seen[t.name] = true
	}
	for i := range c.p.Types {
		if d := c.typ(c.p.Types[i].Name); d != nil && !seen[lower(d.Name)] {
			d.add(Indeterminate, CodeNotSeen, "no tag that was compared shows the type")
		}
	}
	return &Report{Declarations: append(sortedTypes(c.types), rest...), Additional: c.additional(tags)}, nil
}

// additional lists the programs and tags of the user that the project does
// not declare.
func (c *controller) additional(tags []logix.BrowsedTag) []Addition {
	left := exclusions(c.p)
	var out []Addition
	for i := range tags {
		t := &tags[i]
		if t.Kind == logix.KindSystem || t.Kind == logix.KindModule || left[lower(t.Name)] != nil {
			continue
		}
		program, tag := splitProgram(t.Name)
		if left[lower(fullName(program, ""))] != nil {
			continue
		}
		var declared bool
		kind := DeclaredTag
		if t.Kind == logix.KindProgram {
			kind = DeclaredProgram
			_, declared = c.p.Program(program)
		} else {
			_, declared = c.p.Tag(program, tag)
		}
		if !declared {
			out = append(out, Addition{kind, t.Name})
		}
	}
	return sortedAdditions(out)
}

// typ returns the declaration of a type of the project, nil for one that is
// the same everywhere.
func (c *controller) typ(name string) *Declaration {
	kind := c.p.TypeKind(name)
	t, described := c.p.Type(name)
	if kind == l5x.TypeAtomic || kind == l5x.TypeString && !described {
		return nil
	}
	if d, ok := c.types[lower(name)]; ok {
		return d
	}
	d := &Declaration{Kind: DeclaredType, Name: name}
	c.types[lower(name)] = d
	if !described {
		d.add(Indeterminate, CodeNotDescribed, "the project does not describe the type")
		return d
	}
	d.Name = t.Name
	d.add(Indeterminate, CodeMemberAccess, "a controller does not tell the external access of a member")
	if t.IsString() {
		d.add(Indeterminate, CodeFamily, "a controller does not tell that a type is a string type")
	}
	if t.Class != "User" {
		d.differ(Indeterminate, CodeClass, t.Class, "", fmt.Sprintf("the class %s has no known meaning", orNone(t.Class)))
	}
	if !knownFamily(t.Family) {
		d.differ(Indeterminate, CodeFamily, t.Family, "", fmt.Sprintf("the family %s has no known meaning", orNone(t.Family)))
	}
	d.needMembers(t, c.typ)
	return d
}

// tag adds the reasons of a tag. Every way through it ends in the rule for a
// tag whose listing is not documented.
func (c *controller) tag(ctx context.Context, d *Declaration, program string, t *l5x.Tag) error {
	err := c.compareTag(ctx, d, program, t)
	if !listingDocumented(t) {
		for i := range d.Reasons {
			d.Reasons[i].Outcome = Indeterminate
		}
	}
	return err
}

func (c *controller) compareTag(ctx context.Context, d *Declaration, program string, t *l5x.Tag) error {
	ref, err := c.p.Lookup(program, t.Name)
	described := err == nil
	if described {
		d.need(c.typ(ref.Type))
	}
	got := c.listed[lower(d.Name)]
	if got == nil {
		notListed(d, t)
		return nil
	}
	compareListedAccess(d, t.Access, got.Access)
	switch t.Kind {
	case l5x.TagAlias:
		if !described {
			d.differ(Indeterminate, CodeAlias, t.AliasFor, "", "the project does not describe the target "+t.AliasFor)
			return nil
		}
		d.differ(Indeterminate, CodeAlias, ref.Name(), "", "a controller lists an alias as a tag and does not tell that it stands for "+ref.Name())
	case l5x.TagProduced, l5x.TagConsumed:
		d.differ(Indeterminate, CodeKind, kindOfTag(t.Kind), "", "a controller does not tell that a tag is "+kindOfTag(t.Kind))
	default:
	}
	if t.Usage != l5x.UsageNone && t.Usage != l5x.UsageLocal {
		d.differ(Indeterminate, CodeUsage, string(t.Usage), "", fmt.Sprintf("a controller does not tell the usage %q", t.Usage))
	}
	d.differ(Indeterminate, CodeConstant, ref.Constant.String(), "", fmt.Sprintf("a controller does not tell whether a tag is a constant; the project says %s", ref.Constant))
	return c.data(ctx, d, ref.Type, ref.Dims, got, listingDocumented(t))
}

// notListed adds the reason for a tag that the controller does not list. A
// tag without external access is not in the list (1756-PM020H, page 40), and
// neither is one that does not exist.
func notListed(d *Declaration, t *l5x.Tag) {
	switch {
	case t.Access == l5x.AccessNone:
		d.add(Indeterminate, CodeMissing, "not listed, as a tag without external access is; a tag that does not exist is not listed either")
	case t.Access == l5x.AccessUnknown:
		d.add(Indeterminate, CodeMissing, "not listed, and the project does not tell whether it has external access")
	case t.Kind == l5x.TagAlias:
		d.add(Indeterminate, CodeMissing, "not listed; how a controller lists an alias is not documented")
	case !listingDocumented(t):
		d.add(Indeterminate, CodeMissing, fmt.Sprintf("not listed; whether a controller lists a tag with the usage %q is not documented", t.Usage))
	default:
		d.add(Incompatible, CodeMissing, "the controller does not list the tag")
	}
}

func compareListedAccess(d *Declaration, want l5x.Access, got logix.ExternalAccess) {
	listed := map[logix.ExternalAccess]l5x.Access{
		logix.AccessReadWrite: l5x.AccessReadWrite, logix.AccessReadOnly: l5x.AccessReadOnly, logix.AccessNone: l5x.AccessNone,
	}[got]
	switch {
	case want == l5x.AccessUnknown || listed == l5x.AccessUnknown:
		d.differ(Indeterminate, CodeAccess, want.String(), listed.String(), fmt.Sprintf("the external access is %s, and %s in the controller", want, listed))
	case want != listed:
		d.differ(Incompatible, CodeAccess, want.String(), listed.String(), fmt.Sprintf("the external access is %s, and %s in the controller", want, listed))
	}
}

// data compares the type and the dimensions of a tag.
func (c *controller) data(ctx context.Context, d *Declaration, typ string, dims []int, got *logix.BrowsedTag, certain bool) error {
	if got.Kind == logix.KindSystem || got.Kind == logix.KindProgram || got.Kind == logix.KindModule {
		d.add(Incompatible, CodeKind, fmt.Sprintf("the controller has the name for a %s tag", got.Kind))
		return nil
	}
	listed := got.Dims[:got.Type.Dims()]
	same := len(listed) == len(dims)
	for i := 0; same && i < len(dims); i++ {
		same = int64(dims[i]) == int64(listed[i])
	}
	if !same {
		x, y := dimsText(dims), dimsText(listed)
		d.differ(Incompatible, CodeDimensions, x, y, fmt.Sprintf("the dimensions are %s, and %s in the controller", x, y))
	}
	r, err := c.compareType(ctx, typ, len(dims) > 0, got.Type, certain)
	if r != nil {
		d.addReason(*r)
	}
	return err
}

// codes are the type codes of the atomic types (1756-PM020H, page 11).
var codes = map[string]cip.DataType{
	"BOOL": cip.TypeBOOL, "BIT": cip.TypeBOOL,
	"SINT": cip.TypeSINT, "INT": cip.TypeINT, "DINT": cip.TypeDINT, "LINT": cip.TypeLINT,
	"USINT": cip.TypeUSINT, "UINT": cip.TypeUINT, "UDINT": cip.TypeUDINT, "ULINT": cip.TypeULINT,
	"REAL": cip.TypeREAL, "LREAL": cip.TypeLREAL,
}

// compareType gives the reason why a type of the project is not that of the
// controller, nil when it is. For a structure it compares the members as well, in the
// declaration of the type: a difference there is certain when the tag that
// shows the type is.
func (c *controller) compareType(ctx context.Context, typ string, array bool, got logix.SymbolType, certain bool) (*Reason, error) {
	differ := func(o Outcome, actual, format string, args ...any) *Reason {
		return &Reason{Outcome: o, Code: CodeType, Required: typ, Actual: actual, Msg: "the type is " + typ + fmt.Sprintf(format, args...)}
	}
	switch c.p.TypeKind(typ) {
	case l5x.TypeAtomic:
		want, known := codes[strings.ToUpper(typ)]
		if array && want == cip.TypeBOOL {
			want = cip.TypeDWORD // page 49
		}
		switch {
		case got.IsStruct():
			name := c.typeName(ctx, got)
			return differ(Incompatible, name, ", and %s in the controller", name), nil
		case !known:
			return differ(Indeterminate, got.Atomic().String(), ", whose type code is not known, and 0x%02X in the controller", uint16(got.Atomic())), nil
		case got.Atomic() != want:
			return differ(Incompatible, got.Atomic().String(), ", and %s in the controller", got.Atomic()), nil
		}
		return nil, nil
	case l5x.TypeUser, l5x.TypeString:
		if !got.IsStruct() {
			return differ(Incompatible, got.Atomic().String(), ", and %s in the controller", got.Atomic()), nil
		}
	default:
		// The type is not described, which its own declaration says.
		return nil, nil
	}
	t, described := c.p.Type(typ)
	if !described && got.Template() == logix.StringTemplate().ID {
		return nil, nil
	}
	tmpl, err := c.lc.Template(ctx, got.Template())
	if err != nil {
		return nil, fmt.Errorf("template of the type %q: %w", typ, err)
	}
	switch name := templateName(tmpl); {
	case lower(name) != lower(typ):
		return differ(Incompatible, name, ", and %s in the controller", tmpl.Name), nil
	case !described:
		return nil, nil
	}
	return nil, c.members(ctx, t, tmpl, certain)
}

// typeName returns the name of a type of the controller, to describe a
// difference that is established without it. It therefore sends no request: a
// structure whose template the comparison did not read has the template's
// number, which the tag list gave, for a name.
func (c *controller) typeName(ctx context.Context, got logix.SymbolType) string {
	if !got.IsStruct() {
		return got.Atomic().String()
	}
	if tmpl, err := c.lc.Template(held.Only(ctx), got.Template()); err == nil {
		return templateName(tmpl)
	}
	return fmt.Sprintf("structure 0x%04X", got.Template())
}

// listedText writes what a member of the controller is, as [memberText] does,
// given the name of its type ([controller.typeName]).
func listedText(name string, m *logix.Member) string {
	switch {
	case m.Type.Dims() > 0:
		if !m.Type.IsStruct() && m.Type.Atomic() == cip.TypeDWORD {
			name = "BOOL" // as a project calls it, and elements counts them
		}
		return fmt.Sprintf("%s[%d]", name, elements(m))
	case !m.Type.IsStruct() && m.Type.Atomic() == cip.TypeBOOL:
		return fmt.Sprintf("%s at bit %d", name, m.Info)
	default:
		return name
	}
}

// elements returns the number of elements of a member, 0 for a single value.
func elements(m *logix.Member) int {
	switch {
	case m.Type.Dims() == 0:
		return 0
	case !m.Type.IsStruct() && m.Type.Atomic() == cip.TypeDWORD:
		return int(m.Info) * 32 // the array counts DWORDs, as pycomm3 reads it
	default:
		return int(m.Info)
	}
}

// templateName returns the name of a structure as a project calls it.
func templateName(t *logix.Template) string {
	if t.Name == logix.StringTemplate().Name {
		return "STRING"
	}
	return t.Name
}

// members compares a data type with a template, once. The order of the
// members is not compared: how it follows from the declaration is not
// documented.
func (c *controller) members(ctx context.Context, t *l5x.DataType, tmpl *logix.Template, certain bool) error {
	key := seenType{lower(t.Name), tmpl.ID}
	if c.seen[key] {
		return nil
	}
	c.seen[key] = true
	d := c.typ(t.Name)
	worst := Incompatible
	if !certain {
		worst = Indeterminate
	}
	differ := func(member, required, actual, format string, args ...any) {
		d.addReason(Reason{Outcome: worst, Code: CodeMembers, Member: member, Required: required, Actual: actual, Msg: "the member " + member + " " + fmt.Sprintf(format, args...)})
	}
	listed := make(map[string]*logix.Member, len(tmpl.Members))
	for i := range tmpl.Members {
		m := &tmpl.Members[i]
		_, declared := t.Member(m.Name)
		twice := listed[lower(m.Name)] != nil
		listed[lower(m.Name)] = m
		if !twice && declared {
			continue
		}
		text := listedText(c.typeName(ctx, m.Type), m)
		if twice {
			differ(m.Name, "", text, "is twice in the controller")
		}
		if !declared {
			differ(m.Name, "", text, "is only in the controller")
		}
	}
	for i := range t.Members {
		m := &t.Members[i]
		got := listed[lower(m.Name)]
		if got == nil {
			if m.Access == l5x.AccessReadWrite || m.Access == l5x.AccessReadOnly {
				differ(m.Name, memberText(m), "", "is not in the controller")
			} else {
				d.addReason(Reason{Outcome: Indeterminate, Code: CodeMembers, Member: m.Name, Required: memberText(m), Msg: fmt.Sprintf("the controller does not list the member %s, whose external access is %s", m.Name, m.Access)})
			}
			continue
		}
		r, err := c.compareType(ctx, m.Type, m.Dimension > 0, got.Type, certain)
		if err != nil {
			return err
		}
		if r != nil {
			if r.Outcome == Incompatible {
				r.Outcome = worst
			}
			r.Code, r.Member, r.Required, r.Actual, r.Msg = CodeMembers, m.Name, memberText(m), listedText(r.Actual, got), fmt.Sprintf("the member %s: %s", m.Name, r.Msg)
			d.addReason(*r)
			continue
		}
		if actual, why := place(m, got, listed[lower(m.Host)]); why != "" {
			differ(m.Name, memberText(m), actual, "%s", why)
		}
	}
	return nil
}

// place compares the size of an array and the place of a bit. It returns what
// the controller has when that is something else, and why it is.
func place(m *l5x.Member, got, host *logix.Member) (actual, why string) {
	if m.Host != "" {
		switch {
		case host == nil || host.Offset != got.Offset:
			return fmt.Sprintf("%s at bit %d of another member", m.Type, got.Info), fmt.Sprintf("is a bit of %s, and of another member in the controller", m.Host)
		case int(got.Info) != m.Bit:
			return fmt.Sprintf("%s at bit %d of %s", m.Type, got.Info, m.Host), fmt.Sprintf("is bit %d of its host, and bit %d in the controller", m.Bit, got.Info)
		}
		return "", ""
	}
	if n := elements(got); n != m.Dimension {
		if actual = m.Type; n > 0 {
			actual = fmt.Sprintf("%s[%d]", m.Type, n)
		}
		return actual, fmt.Sprintf("has %d elements, and %d in the controller", m.Dimension, n)
	}
	return "", ""
}
