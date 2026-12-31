// SPDX-License-Identifier: MIT

package logixproject

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"errors"
	"fmt"
	"go/format"
	"go/token"
	"slices"
	"strconv"
	"strings"

	"github.com/otfabric/go-ethernetip/l5x"
	"github.com/otfabric/go-ethernetip/logix"
)

// GenerateOptions configures [GenerateGo].
type GenerateOptions struct {
	// Package is the package name of the generated file; default "project".
	Package string
	// Source names the L5X file in the header comment.
	Source string
	// License, when set, is written as an SPDX-License-Identifier line
	// ("MIT"); the generated code is otherwise unlabelled, as its licence is
	// its owner's choice.
	License string
	// Tags are the names of the tags to generate, or of parts of them, as for
	// [FingerprintSelection]; all tags of the project when empty.
	Tags []string
}

// maxValue bounds the octets of a value that gets a Go type: a client reads no
// larger one.
const maxValue = 1 << 24

// GenerateGo generates Go source for the data types and tags of a project:
//
//   - the fingerprint of the declarations it was made from;
//   - a struct per data type, with its visible members;
//   - per tag a constant with its name and, when the project permits an
//     access, a function that binds it with [logix.Bind] or
//     [logix.BindReadOnly].
//
// The access in the project comes on top of what the controller is asked at
// run time, and the stricter one counts. A tag gets a binding that can write
// only when the project says Read/Write for it and for every member in it,
// and that it is no constant. An alias is only read, because nothing
// establishes at run time what it stands for. A tag with a part that is
// hidden, or whose access the file does not tell, has a constant and no
// binding, and so has a parameter of a program, a structure with a STRING or
// another predefined type in it, which is not accessed as a whole, and a tag
// whose type has no Go type; a comment says why.
//
// The generated functions have the defaults of Bind, which compares the types,
// notices changes and checks the external access. They have no option to do
// without one of these, no offsets and no values.
//
// The output is formatted and deterministic: the same declarations give the
// same source, in whatever order the file has them.
func GenerateGo(p *l5x.Project, opts GenerateOptions) ([]byte, error) {
	if opts.Package == "" {
		opts.Package = "project"
	}
	if !token.IsIdentifier(opts.Package) || opts.Package == "_" {
		return nil, fmt.Errorf("logixproject: package name %q", opts.Package)
	}
	g := &generator{p: p, idents: map[string]bool{"Fingerprint": true}, types: map[string]*goType{}}
	tags, print := allTags(p), Fingerprint(p)
	if len(opts.Tags) > 0 {
		var err error
		if tags, err = selection(p, opts.Tags); err != nil {
			return nil, err
		}
		h := sha256.New()
		_ = writeSelected(h, p, tags) // a hash does not fail
		print = fingerprint(h.Sum(nil))
	}
	// All types get their names first, so that a selection changes none.
	types := make([]*l5x.DataType, len(p.Types))
	for i := range p.Types {
		types[i] = &p.Types[i]
	}
	slices.SortFunc(types, func(a, b *l5x.DataType) int { return cmp.Compare(lower(a.Name), lower(b.Name)) })
	for _, t := range types {
		g.types[lower(t.Name)] = &goType{decl: t, name: g.ident("", t.Name)}
	}
	var body bytes.Buffer
	g.out = &body
	for _, t := range tags {
		g.tag(t)
	}
	tagText := bytes.Clone(body.Bytes())
	body.Reset()
	for _, t := range types {
		if gt := g.types[lower(t.Name)]; len(opts.Tags) == 0 || gt.used {
			g.typeDecl(gt)
		}
	}
	typeText := bytes.Clone(body.Bytes())
	body.Reset()
	g.header(opts, print)
	body.Write(typeText)
	body.Write(tagText)
	src, err := format.Source(body.Bytes())
	if err != nil {
		return nil, fmt.Errorf("logixproject: generated code does not format: %w", err)
	}
	return src, nil
}

type generator struct {
	p      *l5x.Project
	out    *bytes.Buffer
	idents map[string]bool
	next   map[string]int // the number to try next for a name
	types  map[string]*goType
	binds  bool // a binding was generated
}

// goType is the Go type of a data type of the project.
type goType struct {
	decl *l5x.DataType
	name string
	done bool
	used bool
	// size is a lower bound of its octets, and why says why it has no Go type.
	size int64
	why  string
	// foreign is the type in it that is not user-defined, once it was sought.
	foreign *string
}

func (g *generator) f(format string, args ...any) { fmt.Fprintf(g.out, format, args...) }

// note writes one line of a comment. Every comment is written by it, so that
// no text of a file or a caller ends one: what is not printable ASCII is
// escaped.
func (g *generator) note(format string, args ...any) {
	q := strconv.QuoteToASCII(fmt.Sprintf(format, args...))
	g.f("// %s\n", strings.ReplaceAll(q[1:len(q)-1], `\"`, `"`))
}

// ident turns a Logix name into an exported Go identifier with prefix, and
// reserves it. It keeps the name but for its first letter, so that names which
// differ stay different; what is left collides seldom and gets a number.
func (g *generator) ident(prefix, name string) string {
	base := prefix + exported(name)
	id := base
	for n := max(2, g.next[base]); g.idents[id]; n++ {
		id = base + "_" + strconv.Itoa(n)
		if g.next == nil {
			g.next = map[string]int{}
		}
		g.next[base] = n + 1
	}
	g.idents[id] = true
	return id
}

// exported makes an identifier of a name: ASCII letters, digits and
// underscores, the first an upper-case letter.
func exported(name string) string {
	b := []byte(strings.TrimRight(name, "]"))
	for i, c := range b {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
			b[i] = '_'
		}
	}
	switch {
	case len(b) > 0 && 'a' <= b[0] && b[0] <= 'z':
		b[0] -= 'a' - 'A'
	case len(b) == 0 || b[0] < 'A' || b[0] > 'Z':
		return "X" + string(b)
	}
	return string(b)
}

func (g *generator) header(opts GenerateOptions, fingerprint string) {
	source := opts.Source
	if source == "" {
		source = "an L5X file"
	}
	g.note("Code generated by go-ethernetip logixproject.GenerateGo from %s. DO NOT EDIT.", source)
	g.f("\n")
	if opts.License != "" {
		g.note("SPDX-License-Identifier: %s", opts.License)
		g.f("\n")
	}
	of, by := "the project", "Fingerprint"
	if len(opts.Tags) > 0 {
		of, by = "the tags selected", "FingerprintSelection"
	}
	g.note("Package %s has data types and tags of a Logix project, as its L5X export", opts.Package)
	g.note("declares them.")
	if !g.p.Complete() {
		g.note("The file is a part of a project.")
	}
	g.f("package %s\n\n", opts.Package)
	if g.binds {
		g.f("import (\n\t\"context\"\n\n\t\"github.com/otfabric/go-ethernetip/logix\"\n)\n\n")
	}
	g.note("Fingerprint is that of the declarations of %s this file was made", of)
	g.note("from (logixproject.%s). It does not identify what a controller runs.", by)
	g.f("const Fingerprint = %q\n\n", fingerprint)
}

var atomicGo = map[string]struct {
	name string
	size int64
}{
	"BOOL": {"bool", 1}, "BIT": {"bool", 0},
	"SINT": {"int8", 1}, "INT": {"int16", 2}, "DINT": {"int32", 4}, "LINT": {"int64", 8},
	"USINT": {"uint8", 1}, "UINT": {"uint16", 2}, "UDINT": {"uint32", 4}, "ULINT": {"uint64", 8},
	"REAL": {"float32", 4}, "LREAL": {"float64", 8},
}

// goType returns the Go type of a value, a lower bound of its octets, and why
// there is none.
func (g *generator) goType(typ string, dims []int) (name string, size int64, why string) {
	t := g.types[lower(typ)]
	atomic, ok := atomicGo[strings.ToUpper(typ)]
	switch {
	case ok:
		name, size = atomic.name, atomic.size
	case g.p.TypeKind(typ) == l5x.TypeAtomic:
		return "", 0, fmt.Sprintf("the type %s has no Go type", typ)
	case t != nil:
		g.resolve(t)
		if t.why != "" {
			return "", 0, fmt.Sprintf("the type %s has none: %s", t.decl.Name, t.why)
		}
		name, size = t.name, t.size
	case g.p.TypeKind(typ) == l5x.TypeString:
		name, size = "string", logix.StringSize
	default:
		return "", 0, fmt.Sprintf(`the project does not describe the type "%s"`, typ)
	}
	switch {
	case len(dims) == 0:
		return name, size, ""
	case len(dims) > 1:
		return "", 0, fmt.Sprintf("an array of %d dimensions has no Go type", len(dims))
	case dims[0] < 1:
		return "", 0, "an array without elements has no Go type"
	case name == "bool" && dims[0]%32 != 0:
		return "", 0, fmt.Sprintf("a BOOL array of %d is not a multiple of 32", dims[0])
	case int64(dims[0])*max(size, 1) > maxValue && (name != "bool" || dims[0]/8 > maxValue):
		return "", 0, fmt.Sprintf("more than %d octets", maxValue)
	}
	return fmt.Sprintf("[%d]%s", dims[0], name), int64(dims[0]) * size, ""
}

// resolve finds the size of a type, or why it has no Go type. The reader has
// refused a type that contains itself.
func (g *generator) resolve(t *goType) {
	t.used = true
	if t.done {
		return
	}
	t.done = true
	if !t.decl.Recognized() {
		t.why = fmt.Sprintf(`the class "%s" with the family "%s" has no known meaning`, t.decl.Class, t.decl.Family)
		return
	}
	fields := 0
	for i := range t.decl.Members {
		m := &t.decl.Members[i]
		if m.Hidden {
			continue
		}
		if hiddenName(m.Name) {
			t.why = "its member " + m.Name + " has the name of a hidden one"
			return
		}
		fields++
		_, size, why := g.goType(m.Type, memberDims(m))
		if t.size += size; why == "" && t.size > maxValue {
			why = fmt.Sprintf("more than %d octets", maxValue)
		}
		if why != "" {
			t.why = "its member " + m.Name + ": " + why
			return
		}
	}
	if fields == 0 {
		t.why = "it has no visible member"
	}
}

func memberDims(m *l5x.Member) []int {
	if m.Dimension == 0 {
		return nil
	}
	return []int{m.Dimension}
}

func (g *generator) typeDecl(t *goType) {
	g.resolve(t)
	if t.why != "" {
		g.note("The data type %s has no Go type: %s.", t.decl.Name, t.why)
		g.f("\n")
		return
	}
	g.note("%s is the data type %s.", t.name, t.decl.Name)
	g.f("type %s struct {\n", t.name)
	fields := generator{idents: map[string]bool{}}
	for i := range t.decl.Members {
		m := &t.decl.Members[i]
		if m.Hidden {
			continue
		}
		typ, _, _ := g.goType(m.Type, memberDims(m))
		g.f("\t%s %s `logix:%q` ", fields.ident("", m.Name), typ, m.Name)
		if m.Access != l5x.AccessReadWrite {
			g.note("external access: %s", m.Access)
		} else {
			g.f("\n")
		}
	}
	g.f("}\n\n")
}

// allTags returns all tags of a project, sorted by their names.
func allTags(p *l5x.Project) []namedTag {
	var out []namedTag
	add := func(program string, tags []l5x.Tag) {
		for i := range tags {
			out = append(out, namedTag{program, tags[i].Name, &tags[i]})
		}
	}
	add("", p.Tags)
	for i := range p.Programs {
		add(p.Programs[i].Name, p.Programs[i].Tags)
	}
	return sortedNames(out)
}

func (g *generator) tag(t namedTag) {
	full, id := fullName(t.program, t.name), t.name
	if t.program != "" {
		id = t.program + "_" + t.name
	}
	ref, err := g.p.Lookup(t.program, t.name)
	typ, why := "", ""
	if err != nil {
		why = "the project does not describe what it stands for"
		if !errors.Is(err, l5x.ErrUnresolved) {
			why = "the project does not have what it stands for"
		}
	} else {
		typ, why = g.permitted(t, &ref)
	}
	name := g.ident("Tag", id)
	g.note("%s is the %s %s: %s.", name, g.what(t), full, g.describe(t, &ref, err))
	if why != "" {
		g.note("It has no binding: %s.", why)
	}
	g.f("const %s = %q\n\n", name, full)
	if why != "" {
		return
	}
	g.binds = true
	fn, call, reason := g.ident("Bind", id), "BindReadOnly", readOnly(t, &ref)
	result := "ReadBinding"
	if reason == "" {
		call, result = "Bind", "Binding"
		g.note("%s binds %s with the checks of logix.Bind.", fn, name)
	} else {
		g.note("%s binds %s with the checks of logix.Bind. It cannot write:", fn, name)
		g.note("%s.", reason)
	}
	g.f("func %s(ctx context.Context, c *logix.Client) (*logix.%s[%s], error) {\n\treturn logix.%s[%s](ctx, c, %s)\n}\n\n", fn, result, typ, call, typ, name)
}

func (g *generator) what(t namedTag) string {
	switch {
	case t.tag.Kind == l5x.TagAlias:
		return "alias"
	case t.name != t.tag.Name:
		return "part of a tag"
	default:
		return "tag"
	}
}

// describe says in a comment what the project declares for a tag.
func (g *generator) describe(t namedTag, ref *l5x.Reference, err error) string {
	if err != nil {
		return "for " + t.tag.AliasFor
	}
	s := ref.Type
	if len(ref.Dims) > 0 {
		s += "[" + dimsWord(ref.Dims) + "]"
	}
	if t.tag.Kind == l5x.TagAlias {
		s += " at " + ref.Name()
	}
	s += ", " + ref.Access.String()
	if ref.Constant == l5x.Yes {
		s += ", constant"
	}
	return s
}

// permitted returns the Go type of a tag that the project permits to be read
// as a whole, or why there is no binding.
func (g *generator) permitted(t namedTag, ref *l5x.Reference) (typ, why string) {
	typ, _, why = g.goType(ref.Type, ref.Dims)
	bit := typ == "bool" && len(ref.Path) > 0 && (ref.Path[len(ref.Path)-1] == ']' || isBit(ref.Path))
	switch {
	case !knownStorage(t.tag) || !knownStorage(ref.Tag):
		return "", "how a controller shows a parameter of a program is not documented"
	case ref.Hidden || hiddenName(ref.Path):
		return "", "it is, or is in, a hidden member, which is storage and no value"
	case hiddenName(t.name) || hiddenName(ref.Tag.Name):
		return "", "it has a name of the controller itself or of hidden storage"
	case why != "":
		return "", why
	case len(ref.Tag.Dims) > 1:
		return "", fmt.Sprintf("it is in an array of %d dimensions, and logix.Bind takes one", len(ref.Tag.Dims))
	case bit:
		return "", "it is a bit of another value"
	case g.structure(ref.Type) && g.partial(t) != "":
		return "", g.partial(t)
	case ref.Whole == l5x.AccessNone:
		return "", "it, or a member of it, has no external access"
	case ref.Whole != l5x.AccessReadOnly && ref.Whole != l5x.AccessReadWrite:
		return "", "the external access of all of it is not known"
	}
	return typ, ""
}

// structure reports whether a value of the type is a structure for a client.
// STRING is not, as in [logix.Bind].
func (g *generator) structure(typ string) bool { return g.types[lower(typ)] != nil }

// partial says why a structure in a tag is not read and written as a whole,
// "" when it is. 1756-PM020H allows it for user-defined types that are made
// of such types only (page 43), and logix.Bind keeps to that, also for
// a structure within the tag.
func (g *generator) partial(t namedTag) string {
	ref, err := g.p.Lookup(t.program, t.tag.Name)
	if err != nil {
		return "the project does not describe it"
	}
	if inner := g.foreign(ref.Type); inner != "" {
		return fmt.Sprintf("%s has the type %s in it, and is then not accessed as a whole but by its atomic members (1756-PM020H)", t.tag.Name, inner)
	}
	return ""
}

// foreign returns the type in typ, or typ itself, that is not user-defined.
func (g *generator) foreign(typ string) string {
	t := g.types[lower(typ)]
	if t == nil {
		if _, ok := atomicGo[strings.ToUpper(typ)]; ok {
			return ""
		}
		return typ
	}
	if t.foreign != nil {
		return *t.foreign
	}
	odd := func(s string) bool { return strings.HasPrefix(s, "__") || strings.Contains(s, ":") }
	inner := ""
	if m := t.decl.Members; odd(t.decl.Name) || len(m) > 0 && odd(m[0].Name) {
		inner = t.decl.Name
	}
	for i := 0; i < len(t.decl.Members) && inner == ""; i++ {
		inner = g.foreign(t.decl.Members[i].Type)
	}
	t.foreign = &inner
	return inner
}

// hiddenName reports whether a name, or one in a path, is of the kind that a
// controller gives to its own tags and to hidden members, whatever the file
// says about it.
func hiddenName(path string) bool {
	return slices.ContainsFunc(strings.Split(path, "."), func(s string) bool { return logix.Member{Name: strings.ToUpper(s)}.Hidden() })
}

// knownStorage reports whether a tag is no parameter.
func knownStorage(t *l5x.Tag) bool { return t.Usage == l5x.UsageNone || t.Usage == l5x.UsageLocal }

// isBit reports whether a path ends with the number of a bit.
func isBit(path string) bool {
	last := path[strings.LastIndexByte(path, '.')+1:]
	return last != "" && '0' <= last[0] && last[0] <= '9'
}

// readOnly says why a tag that is read must not be written, "" when it may.
func readOnly(t namedTag, ref *l5x.Reference) string {
	switch {
	case t.tag.Kind == l5x.TagAlias:
		return "a controller does not tell what an alias stands for"
	case ref.Constant == l5x.Yes:
		return "it is a constant"
	case ref.Constant != l5x.No:
		return "the project does not tell whether it is a constant"
	case t.tag.Kind == l5x.TagConsumed:
		return "it is a consumed tag, which its producer writes"
	case ref.Access != l5x.AccessReadWrite:
		return "its external access is " + ref.Access.String()
	case !ref.Writable():
		return "a member of it is Read Only"
	}
	return ""
}
