// SPDX-License-Identifier: MIT

package logixproject

import (
	"cmp"
	"fmt"
	"slices"

	"github.com/otfabric/go-ethernetip/l5x"
)

// Compare reports whether actual has what required declares: its data types,
// programs and tags, with the same type, dimensions, usage, access, constant
// and, for an alias, the same storage. What only actual has is listed in
// [Report.Additional].
//
// A declaration that actual does not have is a certain difference only when
// actual is a whole project ([l5x.Project.Complete]); a part may leave it
// out. Values, descriptions and the radix are not compared.
func Compare(required, actual *l5x.Project) *Report {
	c := &projects{
		a: required, b: actual, excludedA: excludedNames(required), excludedB: excludedNames(actual),
		namedB: namedTypes(actual), types: map[string]*Declaration{},
	}
	for i := range actual.Skipped {
		c.encodedB = c.encodedB || actual.Skipped[i].Element == "EncodedData"
	}
	for i := range required.Types {
		c.typ(required.Types[i].Name)
	}
	var rest []*Declaration
	for i := range required.Excluded {
		rest = append(rest, excluded(&required.Excluded[i]))
	}
	for i := range required.Tags {
		rest = append(rest, c.tag("", &required.Tags[i]))
	}
	for i := range required.Programs {
		pr := &required.Programs[i]
		rest = append(rest, c.program(pr))
		for j := range pr.Tags {
			rest = append(rest, c.tag(pr.Name, &pr.Tags[j]))
		}
	}
	r := &Report{Declarations: append(sortedTypes(c.types), rest...), Additional: c.additional()}
	return r.finish()
}

func sortedTypes(types map[string]*Declaration) []*Declaration {
	out := make([]*Declaration, 0, len(types))
	for _, d := range types {
		out = append(out, d)
	}
	slices.SortFunc(out, func(a, b *Declaration) int { return cmp.Compare(lower(a.Name), lower(b.Name)) })
	return out
}

func excluded(x *l5x.Exclusion) *Declaration {
	d := &Declaration{Kind: DeclaredTag, Name: x.Name}
	if program, tag := splitProgram(x.Name); program != "" && tag == "" {
		d.Kind = DeclaredProgram
	}
	d.add(Excluded, CodeExcluded, x.Reason)
	return d
}

// projects compares project b with a, which is required.
type projects struct {
	a, b                 *l5x.Project
	excludedA, excludedB map[string]bool
	// encodedB: b has data types whose content, name included, is not read.
	encodedB bool
	// namedB are the data types that b uses.
	namedB map[string]bool
	types  map[string]*Declaration
}

// missing adds the reason for a declaration that b does not have.
func (c *projects) missing(d *Declaration) {
	program, _ := splitProgram(d.Name)
	switch {
	case d.Kind == DeclaredType:
		// Only programs and tags are excluded.
	case c.excludedB[lower(d.Name)]:
		d.add(Indeterminate, CodeExcluded, "the other project has the name and leaves it out")
		return
	case program != "" && c.excludedB[lower(fullName(program, ""))]:
		d.add(Indeterminate, CodeExcluded, "the other project leaves the program out")
		return
	}
	switch {
	case !c.b.Complete():
		d.add(Indeterminate, CodeMissing, "not in the other file, which is a part of a project")
	case d.Kind == DeclaredType && c.encodedB:
		d.add(Indeterminate, CodeMissing, "not in the other project, which has data types that are encoded")
	default:
		d.add(Incompatible, CodeMissing, "not in the other project")
	}
}

func (c *projects) program(pr *l5x.Program) *Declaration {
	d := &Declaration{Kind: DeclaredProgram, Name: fullName(pr.Name, "")}
	if _, ok := c.b.Program(pr.Name); !ok {
		c.missing(d)
	}
	return d
}

// typ returns the result for a data type that a names, nil for one that is
// the same everywhere.
func (c *projects) typ(name string) *Declaration {
	kind := c.a.TypeKind(name)
	a, described := c.a.Type(name)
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
	d.Name = a.Name
	d.needMembers(a, c.typ)
	b, ok := c.b.Type(name)
	switch {
	case ok:
		compareTypes(d, a, b)
	case c.b.TypeKind(name) == l5x.TypeInstruction:
		d.add(Incompatible, CodeType, "the other project has an Add-On Instruction of that name")
	case c.namedB[lower(name)]:
		d.add(Indeterminate, CodeNotDescribed, "the other project names the type and does not describe it")
	default:
		c.missing(d)
	}
	return d
}

// namedTypes returns the data types that a project uses, described or not.
func namedTypes(p *l5x.Project) map[string]bool {
	names := map[string]bool{}
	for i := range p.Types {
		for j := range p.Types[i].Members {
			names[lower(p.Types[i].Members[j].Type)] = true
		}
	}
	add := func(tags []l5x.Tag) {
		for i := range tags {
			names[lower(tags[i].Type)] = true
		}
	}
	add(p.Tags)
	for i := range p.Programs {
		add(p.Programs[i].Tags)
	}
	return names
}

func compareTypes(d *Declaration, a, b *l5x.DataType) {
	differs(d, CodeFamily, "family", a.Family, b.Family, knownFamily(a.Family) && knownFamily(b.Family))
	differs(d, CodeFamily, "class", a.Class, b.Class, a.Class == "User" && b.Class == "User" || a.Class != "" && b.Class != "" && a.Class != b.Class)
	sameNames := true
	for i := range a.Members {
		m := &a.Members[i]
		n, ok := b.Member(m.Name)
		if !ok {
			sameNames = false
			d.addMember(m.Name, Incompatible, CodeMembers, fmt.Sprintf("the member %s is not in the other type", m.Name))
			continue
		}
		if x, y := memberText(m), memberText(n); lower(x) != lower(y) {
			d.addMember(m.Name, Incompatible, CodeMembers, fmt.Sprintf("the member %s is %s, and %s in the other type", m.Name, x, y))
		}
		compareAccess(d, m.Name, CodeMemberAccess, "the external access of the member "+m.Name, m.Access, n.Access)
	}
	for i := range b.Members {
		if _, ok := a.Member(b.Members[i].Name); !ok {
			sameNames = false
			d.addMember(b.Members[i].Name, Incompatible, CodeMembers, fmt.Sprintf("the member %s is only in the other type", b.Members[i].Name))
		}
	}
	if !sameNames {
		return
	}
	for i := range a.Members {
		if lower(a.Members[i].Name) != lower(b.Members[i].Name) {
			d.add(Incompatible, CodeMembers, "the members are in another order")
			return
		}
	}
}

func knownFamily(s string) bool { return s == "NoFamily" || s == "StringFamily" }

// memberText writes what a member is, apart from its access.
func memberText(m *l5x.Member) string {
	s := m.Type
	if m.Dimension > 0 {
		s += fmt.Sprintf("[%d]", m.Dimension)
	}
	if m.Host != "" {
		s += fmt.Sprintf(" at bit %d of %s", m.Bit, m.Host)
	}
	if m.Hidden {
		s += ", hidden"
	}
	return s
}

// differs adds a reason when two words are not equal, or are not known to
// mean the same because one has no known meaning.
func differs(d *Declaration, code, what, a, b string, known bool) {
	switch {
	case !known:
		d.add(Indeterminate, code, fmt.Sprintf("the %s is %s, and %s in the other project: not all is known", what, orNone(a), orNone(b)))
	case a != b:
		d.add(Incompatible, code, fmt.Sprintf("the %s is %s, and %s in the other project", what, orNone(a), orNone(b)))
	}
}

func orNone(s string) string {
	if s == "" {
		return "not given"
	}
	return fmt.Sprintf("%q", s)
}

// compareAccess reports whether both are known.
func compareAccess(d *Declaration, member, code, what string, a, b l5x.Access) bool {
	known := a != l5x.AccessUnknown && b != l5x.AccessUnknown
	switch {
	case !known:
		d.addMember(member, Indeterminate, code, fmt.Sprintf("%s is %s, and %s in the other project", what, a, b))
	case a != b:
		d.addMember(member, Incompatible, code, fmt.Sprintf("%s is %s, and %s in the other project", what, a, b))
	}
	return known
}

func knownUsage(u l5x.Usage) bool {
	switch u {
	case l5x.UsageNone, l5x.UsageLocal, l5x.UsageInput, l5x.UsageOutput, l5x.UsageInOut, l5x.UsagePublic:
		return true
	default:
		return false
	}
}

// usageOf gives a tag without a usage that of a local tag, which is what it
// is: exports leave it out.
func usageOf(u l5x.Usage) string {
	if u == l5x.UsageNone {
		u = l5x.UsageLocal
	}
	return string(u)
}

func (c *projects) tag(program string, a *l5x.Tag) *Declaration {
	d := &Declaration{Kind: DeclaredTag, Name: fullName(program, a.Name)}
	ra, errA := c.a.Lookup(program, a.Name)
	if errA == nil {
		d.need(c.typ(ra.Type))
	}
	b, ok := c.b.Tag(program, a.Name)
	if !ok {
		c.missing(d)
		return d
	}
	if a.Kind != b.Kind {
		d.add(Incompatible, CodeKind, fmt.Sprintf("the tag is %s, and %s in the other project", kindOfTag(a.Kind), kindOfTag(b.Kind)))
	}
	differs(d, CodeUsage, "usage", usageOf(a.Usage), usageOf(b.Usage), knownUsage(a.Usage) && knownUsage(b.Usage))
	known := compareAccess(d, "", CodeAccess, "the declared external access", a.Access, b.Access)

	rb, errB := c.b.Lookup(program, a.Name)
	if errA != nil || errB != nil {
		d.add(Indeterminate, CodeAlias, fmt.Sprintf("the target is %s, and %s in the other project: not both are described", target(a), target(b)))
		return d
	}
	if x, y := ra.Name(), rb.Name(); lower(x) != lower(y) {
		d.add(Incompatible, CodeAlias, fmt.Sprintf("the storage is that of %s, and of %s in the other project", x, y))
	}
	if lower(ra.Type) != lower(rb.Type) {
		d.add(Incompatible, CodeType, fmt.Sprintf("the type is %s, and %s in the other project", ra.Type, rb.Type))
	}
	if !slices.Equal(ra.Dims, rb.Dims) {
		d.add(Incompatible, CodeDimensions, fmt.Sprintf("the dimensions are %s, and %s in the other project", dimsWord(ra.Dims), dimsWord(rb.Dims)))
	}
	if x, y := ra.Constant, rb.Constant; x == l5x.Unknown || y == l5x.Unknown {
		d.add(Indeterminate, CodeConstant, fmt.Sprintf("constant is %s, and %s in the other project", x, y))
	} else if x != y {
		d.add(Incompatible, CodeConstant, fmt.Sprintf("constant is %s, and %s in the other project", x, y))
	}
	if known {
		compareAccess(d, "", CodeEffectiveAccess, "the effective external access", ra.Access, rb.Access)
	}
	return d
}

func target(t *l5x.Tag) string {
	switch {
	case t.Kind != l5x.TagAlias:
		return "the tag itself"
	case t.Target == nil:
		return t.AliasFor + " (not described)"
	default:
		return t.Target.Name()
	}
}

// additional lists what only b has.
func (c *projects) additional() []Addition {
	var out []Addition
	for i := range c.b.Types {
		if _, ok := c.a.Type(c.b.Types[i].Name); !ok {
			out = append(out, Addition{DeclaredType, c.b.Types[i].Name})
		}
	}
	add := func(program string, tags []l5x.Tag) {
		for i := range tags {
			full := fullName(program, tags[i].Name)
			if _, ok := c.a.Tag(program, tags[i].Name); !ok && !c.excludedA[lower(full)] {
				out = append(out, Addition{DeclaredTag, full})
			}
		}
	}
	add("", c.b.Tags)
	for i := range c.b.Programs {
		pr := &c.b.Programs[i]
		full := fullName(pr.Name, "")
		if c.excludedA[lower(full)] {
			continue
		}
		if _, ok := c.a.Program(pr.Name); !ok {
			out = append(out, Addition{DeclaredProgram, full})
		}
		add(pr.Name, pr.Tags)
	}
	return sortedAdditions(out)
}

// sortedAdditions sorts by name, and names that are equal by kind.
func sortedAdditions(all []Addition) []Addition {
	slices.SortFunc(all, func(a, b Addition) int {
		return cmp.Or(cmp.Compare(lower(a.Name), lower(b.Name)), cmp.Compare(a.Kind, b.Kind))
	})
	return all
}
