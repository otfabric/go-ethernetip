// SPDX-License-Identifier: MIT

package l5x

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Reference is what a name stands for: a tag, a member, an element or a bit,
// after all aliases on the way.
type Reference struct {
	// Program is the scope of Tag, empty for the controller, and Tag the tag
	// that has the storage.
	Program string
	Tag     *Tag
	// Path is what follows the tag: "", ".Limit.High", "[2].Speed", ".5".
	Path string
	// Type is the data type of the value, BOOL for a bit, and Dims are its
	// dimensions, nil for a single value.
	Type string
	Dims []int
	// Access is the least access of all names on the way: aliases, the tag
	// and every member.
	Access Access
	// Whole is the least of Access and of all members in the value. Only
	// with it may a structure be read or written as a whole
	// (1756-PM020H, page 33). It is unknown for a structure of a type that
	// the file does not describe or that is not [DataType.Recognized].
	Whole Access
	// Constant is that of the tag. A constant is not to be written.
	Constant Flag
	// Hidden says that a member on the way is hidden ([Member.Hidden]): it is
	// storage for BIT members, and no value for a client.
	Hidden bool
}

// Name returns the full name, "Program:Main.Pump.Speed", without aliases.
func (r *Reference) Name() string { return scoped(r.Program, r.Tag.Name) + r.Path }

// Writable reports whether the file says that a client may write the value
// as a whole: Whole is Read/Write, the tag is no constant and the value is not
// hidden. What the file leaves open is not writable.
func (r *Reference) Writable() bool {
	return r.Whole == AccessReadWrite && r.Constant == No && !r.Hidden
}

// Lookup returns what name stands for in a program, or in the controller
// scope when program is empty. As in the logic of a program, a name that the
// program does not have is one of the controller.
//
// It fails with [ErrNotFound] when the project does not have the name and
// with [ErrUnresolved] when the file does not describe what it stands for.
func (p *Project) Lookup(program, name string) (Reference, error) {
	return p.lookup(program, name, nil)
}

func lookupError(err error, where, format string, args ...any) error {
	return &Error{Where: where, Msg: message(format, args...), Err: err}
}

// stores reports whether a tag with this usage in a program, or in the
// controller scope when program is empty, is known to have an external access
// of its own. An InOut parameter stands for another tag, and what a usage
// without a known meaning does is not known: the access that the file writes
// for such a tag establishes nothing.
func (u Usage) stores(program string) bool {
	switch u {
	case UsageNone:
		return true
	case UsageLocal, UsageInput, UsageOutput, UsagePublic:
		return program != ""
	default:
		return false
	}
}

// lookup follows the aliases in chain to name.
func (p *Project) lookup(program, name string, chain []*Tag) (Reference, error) {
	full := scoped(program, name)
	if len(name) > p.limits.NameLength {
		return Reference{}, lookupError(ErrLimit, "", "a name of more than %d octets", p.limits.NameLength)
	}
	if strings.HasPrefix(name, `\`) {
		return Reference{}, lookupError(ErrUnresolved, full, "the name of another program is not followed")
	}
	base, path := name, ""
	if i := strings.IndexAny(name, ".["); i >= 0 {
		base, path = name[:i], name[i:]
	}
	if program != "" {
		if _, ok := p.programs[fold(program)]; !ok {
			if why, ok := p.excluded[fold(scoped(program, ""))]; ok {
				return Reference{}, lookupError(ErrUnresolved, full, "%s was left out", why)
			}
			return Reference{}, lookupError(ErrNotFound, full, "no program %q", program)
		}
	}
	for _, scope := range []string{program, ""} {
		if t, ok := p.Tag(scope, base); ok {
			return p.follow(scope, t, path, chain)
		}
		if why, ok := p.excluded[fold(scoped(scope, base))]; ok {
			return Reference{}, lookupError(ErrUnresolved, full, "%s was left out", why)
		}
	}
	if strings.Contains(base, ":") {
		return Reference{}, lookupError(ErrUnresolved, full, "a tag of a module")
	}
	return Reference{}, lookupError(ErrNotFound, full, "no tag %q", base)
}

// follow goes from a tag along a path.
func (p *Project) follow(program string, t *Tag, path string, chain []*Tag) (Reference, error) {
	where := scoped(program, t.Name)
	r := Reference{Program: program, Tag: t, Type: t.Type, Dims: t.Dims, Access: t.Access, Constant: t.Constant}
	if !t.Usage.stores(program) {
		r.Access = least(t.Access, AccessUnknown)
	}
	if t.Kind == TagAlias {
		if slices.Contains(chain, t) {
			return r, &Error{Line: t.Line, Where: where, Msg: "an alias of itself", Err: ErrInvalid}
		}
		if len(chain) >= p.limits.AliasDepth {
			return r, &Error{Line: t.Line, Where: where, Msg: fmt.Sprintf("more than %d aliases follow each other", p.limits.AliasDepth), Err: ErrLimit}
		}
		target, err := p.lookup(program, t.AliasFor, append(chain, t))
		if err != nil {
			return r, err
		}
		target.Access = least(r.Access, target.Access)
		if t.Constant == Yes {
			target.Constant = Yes
		}
		r = target
	}
	for path != "" {
		var err error
		if path, err = p.step(&r, path); err != nil {
			return r, err
		}
	}
	r.Whole = least(r.Access, p.whole(r.Type))
	return r, nil
}

// step takes the first part of a path, "[1,2]", ".Member" or ".5", and
// returns the rest.
func (p *Project) step(r *Reference, path string) (string, error) {
	if path[0] == '[' {
		end := strings.IndexByte(path, ']')
		if end < 0 || r.Dims == nil {
			return "", lookupError(ErrNotFound, r.Name()+path, "no element of an array")
		}
		at, ok := indexes(path[:end+1], r.Dims)
		if !ok {
			return "", lookupError(ErrNotFound, r.Name()+path, "not an index of the dimensions %v", r.Dims)
		}
		r.Path, r.Dims = r.Path+"["+strings.ReplaceAll(strings.Trim(fmt.Sprint(at), "[]"), " ", ",")+"]", nil
		return path[end+1:], nil
	}
	rest := ""
	member := path[1:]
	if i := strings.IndexAny(member, ".["); i >= 0 {
		member, rest = member[:i], member[i:]
	}
	if path[0] != '.' || member == "" {
		return "", lookupError(ErrNotFound, r.Name()+path, "neither a member nor an element")
	}
	if r.Dims != nil {
		return "", lookupError(ErrNotFound, r.Name()+path, "a member of an array without an index")
	}
	kind := p.TypeKind(r.Type)
	if n, err := strconv.ParseUint(member, 10, 8); err == nil && kind == TypeAtomic {
		a := atomics[strings.ToUpper(r.Type)]
		if a.kind != KindInt && a.kind != KindUint || int(n) >= a.bits {
			return "", lookupError(ErrNotFound, r.Name()+path, "no bit %d in a value of the type %s", n, r.Type)
		}
		r.Path, r.Type = r.Path+"."+strconv.FormatUint(n, 10), "BOOL"
		return rest, nil
	}
	switch t, declared := p.Type(r.Type); {
	case declared:
		m, ok := t.Member(member)
		if !ok {
			return "", lookupError(ErrNotFound, r.Name()+path, "the type %s has no member %q", t.Name, member)
		}
		r.Path, r.Type, r.Dims, r.Access = r.Path+"."+m.Name, m.Type, m.dims(), least(r.Access, m.Access)
		if !t.Recognized() {
			r.Access = least(r.Access, AccessUnknown)
		}
		r.Hidden = r.Hidden || m.Hidden
		if m.Host != "" {
			r.Type = "BOOL"
		}
	case kind == TypeString && strings.EqualFold(member, "LEN"):
		r.Path, r.Type = r.Path+".LEN", "DINT"
	case kind == TypeString && strings.EqualFold(member, "DATA"):
		r.Path, r.Type, r.Dims = r.Path+".DATA", "SINT", []int{stringLength}
	case kind == TypeAtomic:
		return "", lookupError(ErrNotFound, r.Name()+path, "a value of the type %s has no member %q", r.Type, member)
	default:
		return "", lookupError(ErrUnresolved, r.Name()+path, "the file does not describe the type %s", r.Type)
	}
	return rest, nil
}

// whole returns the least access of all members in a value of the type.
func (p *Project) whole(typ string) Access {
	if t, ok := p.Type(typ); ok {
		return t.whole
	}
	if k := p.TypeKind(typ); k == TypeAtomic || k == TypeString {
		return AccessReadWrite
	}
	return AccessUnknown
}

// link checks the parts of the project against each other, once the whole
// file is read.
func (p *Project) link() error {
	if err := p.linkTypes(); err != nil {
		return err
	}
	for i := range p.Instructions {
		c := &p.Instructions[i]
		_, typ := p.types[fold(c.Name)]
		if c.Name != "" && (typ || p.instructions[fold(c.Name)]) {
			return &Error{Line: c.Line, Where: c.Name, Msg: "the name is used twice", Err: ErrInvalid}
		}
		p.instructions[fold(c.Name)] = true
	}
	if err := p.linkTags("", p.Tags, p.tags); err != nil {
		return err
	}
	for i := range p.Programs {
		pr := &p.Programs[i]
		_, twice := p.programs[fold(pr.Name)]
		if _, ok := p.excluded[fold(scoped(pr.Name, ""))]; ok || twice {
			return &Error{Line: pr.Line, Where: scoped(pr.Name, ""), Msg: "the name is used twice", Err: ErrInvalid}
		}
		p.programs[fold(pr.Name)] = pr
		pr.tags = make(map[string]*Tag, len(pr.Tags))
		if err := p.linkTags(pr.Name, pr.Tags, pr.tags); err != nil {
			return err
		}
	}
	named := map[string]bool{}
	for i := range p.Types {
		t := &p.Types[i]
		for j := range t.Members {
			m := &t.Members[j]
			p.nameType(named, m.Type, t.Name+"."+m.Name, m.Line)
		}
	}
	if err := p.settleTags("", p.Tags, named); err != nil {
		return err
	}
	for i := range p.Programs {
		if err := p.settleTags(p.Programs[i].Name, p.Programs[i].Tags, named); err != nil {
			return err
		}
	}
	slices.SortStableFunc(p.Problems, func(a, b Problem) int { return a.Line - b.Line })
	return nil
}

func (p *Project) linkTypes() error {
	for i := range p.Types {
		t := &p.Types[i]
		if _, ok := p.types[fold(t.Name)]; ok {
			return &Error{Line: t.Line, Where: t.Name, Msg: "the name is used twice", Err: ErrInvalid}
		}
		if _, ok := atomics[strings.ToUpper(t.Name)]; ok || strings.EqualFold(t.Name, "STRING") {
			return &Error{Line: t.Line, Where: t.Name, Msg: "the name is that of a predefined type", Err: ErrInvalid}
		}
		p.types[fold(t.Name)] = t
	}
	for i := range p.Types {
		if err := p.Types[i].hosts(); err != nil {
			return err
		}
	}
	for i := range p.Types {
		if err := p.measure(&p.Types[i], 1); err != nil {
			return err
		}
	}
	return nil
}

// hosts checks that every BIT has a hidden integer of its type as its host
// and a bit of it for itself.
func (t *DataType) hosts() error {
	used := map[string]uint64{}
	for i := range t.Members {
		m := &t.Members[i]
		if m.Host == "" {
			continue
		}
		host, ok := t.Member(m.Host)
		var a atomic
		if ok {
			a = atomics[strings.ToUpper(host.Type)]
		}
		key := fold(m.Host)
		switch {
		case !ok || !host.Hidden || host.Dimension != 0 || a.kind != KindInt && a.kind != KindUint || m.Bit >= a.bits:
			return &Error{Line: m.Line, Where: t.Name + "." + m.Name, Msg: "the host is no hidden integer with that bit", Err: ErrInvalid}
		case used[key]>>m.Bit&1 == 1:
			return &Error{Line: m.Line, Where: t.Name + "." + m.Name, Msg: "the bit of the host is used twice", Err: ErrInvalid}
		}
		used[key] |= 1 << m.Bit
	}
	return nil
}

// Heights of a type while and before it is measured.
const (
	unmeasured = 0
	measuring  = -1
)

// measure finds how deep a type is nested, and the least access of all that
// is in it.
func (p *Project) measure(t *DataType, depth int) error {
	switch {
	case t.height == measuring:
		return &Error{Line: t.Line, Where: t.Name, Msg: "the type contains itself", Err: ErrInvalid}
	case t.height != unmeasured:
		return nil
	case depth > p.limits.Nesting:
		return p.tooDeep(t)
	}
	t.height = measuring
	height, access := 0, AccessReadWrite
	if !t.Recognized() {
		access = AccessUnknown
	}
	for i := range t.Members {
		m := &t.Members[i]
		if inner, ok := p.Type(m.Type); ok {
			if err := p.measure(inner, depth+1); err != nil {
				return err
			}
			height = max(height, inner.height)
		}
		access = least(access, least(m.Access, p.whole(m.Type)))
	}
	t.whole = access
	if t.height = height + 1; t.height > p.limits.Nesting {
		return p.tooDeep(t)
	}
	return nil
}

func (p *Project) tooDeep(t *DataType) error {
	return &Error{Line: t.Line, Where: t.Name, Msg: fmt.Sprintf("data types nested deeper than %d", p.limits.Nesting), Err: ErrLimit}
}

func (p *Project) linkTags(program string, tags []Tag, to map[string]*Tag) error {
	for i := range tags {
		t := &tags[i]
		_, twice := to[fold(t.Name)]
		if _, ok := p.excluded[fold(scoped(program, t.Name))]; ok || twice {
			return &Error{Line: t.Line, Where: scoped(program, t.Name), Msg: "the name is used twice in its scope", Err: ErrInvalid}
		}
		to[fold(t.Name)] = t
	}
	return nil
}

// nameType lists a type that the file does not describe, once.
func (p *Project) nameType(named map[string]bool, typ, where string, line int) {
	switch p.TypeKind(typ) {
	case TypeAtomic, TypeString, TypeUser:
		return
	default:
	}
	if named[fold(typ)] {
		return
	}
	named[fold(typ)] = true
	p.Problems = append(p.Problems, Problem{
		Severity: Info, Code: ProblemType, Type: typ, Where: where, Line: line,
		Msg: message("the file does not describe the data type %s", typ),
	})
}

// settleTags resolves the aliases and settles the values of a scope.
func (p *Project) settleTags(program string, tags []Tag, named map[string]bool) error {
	for i := range tags {
		t := &tags[i]
		where := scoped(program, t.Name)
		if t.Kind == TagAlias {
			r, err := p.follow(program, t, "", nil)
			if errors.Is(err, ErrInvalid) || errors.Is(err, ErrLimit) {
				return err
			}
			if err == nil {
				t.Target = &r
			} else {
				p.aliasProblem(t, where, err)
			}
			if t.Value.present {
				t.Value.refuse("a value of an alias")
			}
			continue
		}
		p.nameType(named, t.Type, where, t.Line)
		if !t.Value.present {
			continue
		}
		if t.Value.Kind == KindString && t.Value.Type == "" {
			t.Value.Type = t.Type // the form String does not name it
		}
		s := settler{p: p}
		s.settle(&t.Value, t.Type, t.Dims)
		if t.Value.State != Given {
			sev := Info
			if s.contradiction {
				sev = Warning
			}
			p.Problems = append(p.Problems, Problem{Severity: sev, Code: ProblemValue, Where: where, Msg: t.Value.Reason, Line: t.Line})
		}
	}
	return nil
}

// aliasProblem lists an alias whose target is not described. In a whole
// project a target that does not exist is a contradiction; in a part, the
// rest may have it.
func (p *Project) aliasProblem(t *Tag, where string, err error) {
	sev := Info
	if errors.Is(err, ErrNotFound) && p.Complete() {
		sev = Warning
	}
	msg := err.Error()
	var e *Error
	if errors.As(err, &e) {
		msg = e.Msg
	}
	p.Problems = append(p.Problems, Problem{
		Severity: sev, Code: ProblemAlias, Where: where, Line: t.Line,
		Msg: message("the target %s: %s", t.AliasFor, msg),
	})
}
