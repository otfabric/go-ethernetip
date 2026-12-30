// SPDX-License-Identifier: MIT

package logixproject

import (
	"bufio"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/otfabric/go-ethernetip/l5x"
)

// SchemaVersion is the version of the canonical text of [WriteSchema]. A
// change of the text for the same declarations is a new version.
// Fingerprints of different versions cannot be compared, which is not the
// same as different.
const SchemaVersion = 1

// ErrNoSelection reports a selection without a name.
var ErrNoSelection = errors.New("logixproject: no tag is selected")

// Fingerprint returns "l5x1:" and the SHA-256 of the canonical text of all
// declarations ([WriteSchema]) in hexadecimal.
//
// Two projects with the same fingerprint declare the same, and are equally
// silent about the same: what is unknown, not described or left out in both
// is not shown to be equal. [Compare] tells what that is.
func Fingerprint(p *l5x.Project) string {
	h := sha256.New()
	_ = WriteSchema(h, p) // a hash does not fail
	return fingerprint(h.Sum(nil))
}

// FingerprintSelection returns the fingerprint of the tags named and of what
// they need ([WriteSelection]). It is never that of a whole project.
func FingerprintSelection(p *l5x.Project, tags []string) (string, error) {
	h := sha256.New()
	if err := WriteSelection(h, p, tags); err != nil {
		return "", err
	}
	return fingerprint(h.Sum(nil)), nil
}

func fingerprint(sum []byte) string {
	return "l5x" + strconv.Itoa(SchemaVersion) + ":" + hex.EncodeToString(sum)
}

// WriteSchema writes the canonical text of the declarations of a project:
// data types with their members in the order of the file, and the tags of
// the controller and of each program. Values, descriptions, the radix, the
// controller and everything about the file are not in it, and neither is the
// order of types, programs and tags. The format is in docs/L5X.md.
func WriteSchema(w io.Writer, p *l5x.Project) error {
	s := newSchema(p)
	for i := range p.Types {
		s.addType(p.Types[i].Name)
	}
	for i := range p.Tags {
		s.addTag("", &p.Tags[i])
	}
	for i := range p.Programs {
		pr := &p.Programs[i]
		s.programs[lower(pr.Name)] = true
		for j := range pr.Tags {
			s.addTag(pr.Name, &pr.Tags[j])
		}
	}
	for name := range s.excluded {
		s.needed[name] = true
	}
	return s.write(w, nil)
}

// WriteSelection writes the canonical text of the tags named, with all
// aliases on the way to their storage, that storage, and every data type they
// need. A target that the project excludes is written as excluded. A name is
// that of a tag ("Speed", "Program:Main.Speed") or of a part of one
// ("Pump.Speed"), of which the whole tag is taken. The case of a name, the
// zeros before an index and a name given twice make no difference.
//
// It fails with [ErrNoSelection] without a name, with [l5x.ErrNotFound] when
// the project does not declare one, and with [l5x.ErrUnresolved] for a part of
// what it does not describe, such as a member of a TIMER: select the tag.
func WriteSelection(w io.Writer, p *l5x.Project, tags []string) error {
	names, err := selection(p, tags)
	if err != nil {
		return err
	}
	return writeSelected(w, p, names)
}

func writeSelected(w io.Writer, p *l5x.Project, names []namedTag) error {
	s := newSchema(p)
	selected := make([]string, len(names))
	for i, n := range names {
		selected[i] = lower(fullName(n.program, n.name))
		s.follow(n.program, n.tag.Name)
	}
	slices.Sort(selected)
	return s.write(w, selected)
}

// namedTag is a tag, or a part of one, by its name: name is that of the tag
// and the path to the part.
type namedTag struct {
	program, name string
	tag           *l5x.Tag
}

func (t namedTag) key() string { return lower(fullName(t.program, t.name)) }

// selection returns what names select, once each and in an order that does
// not depend on theirs. The names are written as the project declares them:
// nothing of a name as it was given is kept.
func selection(p *l5x.Project, names []string) ([]namedTag, error) {
	if len(names) == 0 {
		return nil, ErrNoSelection
	}
	out := make([]namedTag, len(names))
	for i, name := range names {
		var err error
		if out[i], err = selected(p, name); err != nil {
			return nil, fmt.Errorf("logixproject: %q: %w", name, err)
		}
	}
	return sortedNames(out), nil
}

func selected(p *l5x.Project, name string) (namedTag, error) {
	program, tag := splitProgram(name)
	if program == "" && tag != name {
		return namedTag{}, l5x.ErrNotFound // "Program:.Speed"
	}
	base := baseOf(tag)
	ref, err := p.Lookup(program, tag)
	t, ok := p.Tag(program, base)
	switch {
	case !ok && err == nil: // Lookup went on to the controller scope
		return namedTag{}, l5x.ErrNotFound
	case !ok:
		return namedTag{}, err
	}
	if program != "" {
		pr, _ := p.Program(program)
		program = pr.Name
	}
	if tag == base {
		// The tag is declared, whether or not what it leads to is described.
		return namedTag{program, t.Name, t}, nil
	}
	if err != nil {
		return namedTag{}, err
	}
	// The path to a part, in the words of the declarations, is what the name
	// adds to the path of the tag itself.
	path := ref.Path
	if t.Target != nil {
		path = path[len(t.Target.Path):]
	}
	return namedTag{program, t.Name + path, t}, nil
}

// sortedNames sorts by program and name, and removes what is there twice.
func sortedNames(tags []namedTag) []namedTag {
	slices.SortFunc(tags, func(a, b namedTag) int {
		return cmp.Or(cmp.Compare(lower(a.program), lower(b.program)), cmp.Compare(a.key(), b.key()))
	})
	return slices.CompactFunc(tags, func(a, b namedTag) bool { return a.key() == b.key() })
}

// schema collects the declarations to write.
type schema struct {
	p           *l5x.Project
	types       map[string]*l5x.DataType
	undescribed map[string]l5x.TypeKind
	tags        map[string]scopedTag
	programs    map[string]bool
	excluded    map[string]*l5x.Exclusion
	// needed are the excluded names that are to be written.
	needed map[string]bool
}

type scopedTag struct {
	program string
	*l5x.Tag
}

func newSchema(p *l5x.Project) *schema {
	return &schema{
		p: p, types: map[string]*l5x.DataType{}, undescribed: map[string]l5x.TypeKind{},
		tags: map[string]scopedTag{}, programs: map[string]bool{}, excluded: exclusions(p), needed: map[string]bool{},
	}
}

// exclusions returns what a project leaves out, by name in lower case.
func exclusions(p *l5x.Project) map[string]*l5x.Exclusion {
	names := make(map[string]*l5x.Exclusion, len(p.Excluded))
	for i := range p.Excluded {
		names[lower(p.Excluded[i].Name)] = &p.Excluded[i]
	}
	return names
}

// addType adds a type and all types in it.
func (s *schema) addType(name string) {
	key := lower(name)
	if s.types[key] != nil {
		return
	}
	switch k := s.p.TypeKind(name); k {
	case l5x.TypeAtomic, l5x.TypeString, l5x.TypeUser:
	default:
		if name != "" {
			s.undescribed[key] = k
		}
		return
	}
	t, ok := s.p.Type(name)
	if !ok {
		return
	}
	s.types[key] = t
	for i := range t.Members {
		s.addType(t.Members[i].Type)
	}
}

func (s *schema) addTag(program string, t *l5x.Tag) {
	if program != "" {
		s.programs[lower(program)] = true
	}
	s.tags[lower(fullName(program, t.Name))] = scopedTag{program, t}
	s.addType(t.Type)
}

// follow adds the tag of name and, for an alias, what it leads to.
func (s *schema) follow(program, name string) {
	for {
		t, ok := s.p.Tag(program, baseOf(name))
		if !ok && !s.leftOut(program, baseOf(name)) && program != "" {
			program = ""
			t, ok = s.p.Tag("", baseOf(name))
		}
		if !ok {
			s.leftOut(program, baseOf(name))
			return // the target is not in the project
		}
		if _, done := s.tags[lower(fullName(program, t.Name))]; done {
			return
		}
		s.addTag(program, t)
		if t.Kind != l5x.TagAlias {
			return
		}
		name = t.AliasFor
		if other, rest, ok := strings.Cut(name, "."); ok && strings.HasPrefix(other, `\`) {
			// A tag of another program. l5x does not resolve it; that the file
			// declares it or leaves it out counts nevertheless.
			program, name = other[1:], rest
			if _, ok := s.p.Tag(program, baseOf(name)); !ok {
				s.leftOut(program, baseOf(name))
				return
			}
		}
	}
}

// leftOut reports whether the project excludes a tag or its program, and
// notes that the selection needs what is excluded.
func (s *schema) leftOut(program, tag string) bool {
	for _, full := range []string{lower(fullName(program, tag)), lower(fullName(program, ""))} {
		if s.excluded[full] != nil {
			s.needed[full] = true
			return true
		}
	}
	return false
}

func (s *schema) write(to io.Writer, selected []string) error {
	w := bufio.NewWriter(to)
	line := func(fields ...string) { _, _ = w.WriteString(strings.Join(fields, "\t") + "\n") }
	extent, what := "part", "all"
	if s.p.Complete() {
		extent = "complete"
	}
	if selected != nil {
		what = "selection"
	}
	line("otfabric-l5x-schema", strconv.Itoa(SchemaVersion), extent, what)
	for _, n := range selected {
		line("selected", quote(n))
	}
	for _, key := range slices.Sorted(maps.Keys(s.types)) {
		t := s.types[key]
		line("type", quote(key), quote(t.Family), quote(t.Class))
		for i := range t.Members {
			m := &t.Members[i]
			hidden, host := "visible", "-"
			if m.Hidden {
				hidden = "hidden"
			}
			if m.Host != "" {
				host = quote(lower(m.Host)) + "." + strconv.Itoa(m.Bit)
			}
			line("member", quote(lower(m.Name)), quote(lower(m.Type)), strconv.Itoa(m.Dimension), accessWord(m.Access), hidden, host)
		}
	}
	for _, key := range slices.Sorted(maps.Keys(s.undescribed)) {
		line("undescribed", quote(key), kindWord(s.undescribed[key]))
	}
	tags := slices.Collect(maps.Values(s.tags))
	slices.SortFunc(tags, func(a, b scopedTag) int {
		return cmp.Or(cmp.Compare(lower(a.program), lower(b.program)), cmp.Compare(lower(a.Name), lower(b.Name)))
	})
	next := 0
	scope := func(program string) {
		for ; next < len(tags) && lower(tags[next].program) == program; next++ {
			line(tagFields(tags[next])...)
		}
	}
	scope("")
	for _, pr := range slices.Sorted(maps.Keys(s.programs)) {
		line("program", quote(pr))
		scope(pr)
	}
	for _, n := range slices.Sorted(maps.Keys(s.needed)) {
		line("excluded", quote(n))
	}
	return w.Flush()
}

func tagFields(t scopedTag) []string {
	f := []string{
		"tag", quote(lower(t.Name)), kindOfTag(t.Kind), quote(string(t.Usage)), quote(lower(t.Type)), dimsWord(t.Dims),
		accessWord(t.Access), t.Constant.String(),
	}
	if t.Kind != l5x.TagAlias {
		return f
	}
	f = append(f, quote(lower(t.AliasFor)))
	if t.Target == nil {
		return append(f, "unresolved")
	}
	return append(f, "storage", quote(lower(t.Target.Name())))
}

// The words of the canonical text. They are part of its version and do not
// follow the names that are shown to people.

func accessWord(a l5x.Access) string {
	switch a {
	case l5x.AccessReadWrite:
		return "read-write"
	case l5x.AccessReadOnly:
		return "read-only"
	case l5x.AccessNone:
		return "none"
	default:
		return "unknown"
	}
}

func kindOfTag(k l5x.TagKind) string {
	switch k {
	case l5x.TagBase:
		return "base"
	case l5x.TagAlias:
		return "alias"
	case l5x.TagProduced:
		return "produced"
	case l5x.TagConsumed:
		return "consumed"
	default:
		return "unknown"
	}
}

func kindWord(k l5x.TypeKind) string {
	switch k {
	case l5x.TypeInstruction:
		return "instruction"
	case l5x.TypeModule:
		return "module"
	default:
		return "unknown"
	}
}

func dimsWord(dims []int) string {
	if dims == nil {
		return "-"
	}
	s := make([]string, len(dims))
	for i, d := range dims {
		s[i] = strconv.Itoa(d)
	}
	return strings.Join(s, ",")
}

// quote writes a field that comes from the file: in ASCII, so that it does
// not depend on the version of Unicode.
func quote(s string) string { return strconv.QuoteToASCII(s) }

// lower gives the letters A to Z in lower case: a controller ignores their
// case, and names have no others.
func lower(s string) string {
	return strings.Map(func(r rune) rune {
		if 'A' <= r && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, s)
}

func fullName(program, tag string) string {
	switch {
	case program == "":
		return tag
	case tag == "":
		return "Program:" + program
	default:
		return "Program:" + program + "." + tag
	}
}

// splitProgram takes "Program:Main.Speed" apart.
func splitProgram(name string) (program, tag string) {
	const prefix = "program:"
	if len(name) > len(prefix) && strings.EqualFold(name[:len(prefix)], prefix) {
		program, tag, _ = strings.Cut(name[len(prefix):], ".")
		return program, tag
	}
	return "", name
}

// baseOf returns the tag of a name with members and indexes.
func baseOf(name string) string {
	if i := strings.IndexAny(name, ".["); i >= 0 {
		return name[:i]
	}
	return name
}
