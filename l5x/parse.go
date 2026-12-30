// SPDX-License-Identifier: MIT

package l5x

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"hash"
	"io"
	"sort"
	"strconv"
	"strings"
)

// Parse reads an L5X file. It fails when the file is not one, contradicts
// itself or is above a limit ([ErrSyntax], [ErrUnsupported], [ErrInvalid],
// [ErrLimit]); what the file leaves open is no failure and is listed in
// [Project.Problems].
func Parse(r io.Reader, opts ...Option) (*Project, error) {
	lim := DefaultLimits()
	for _, o := range opts {
		o(&lim)
	}
	src := &source{r: r, max: lim.FileSize, sum: sha256.New()}
	p := &Project{
		types: map[string]*DataType{}, tags: map[string]*Tag{}, programs: map[string]*Program{},
		instructions: map[string]bool{}, excluded: map[string]string{}, limits: lim,
	}
	d := &reader{src: src, dec: xml.NewDecoder(src), lim: lim, p: p, skipped: map[string]int{}}
	if err := d.file(); err != nil {
		return nil, err
	}
	p.Source = Source{SHA256: hex.EncodeToString(src.sum.Sum(nil)), Size: src.n}
	for name, n := range d.skipped {
		p.Skipped = append(p.Skipped, Skipped{Element: name, Count: n})
	}
	sort.Slice(p.Skipped, func(i, j int) bool { return p.Skipped[i].Element < p.Skipped[j].Element })
	if err := p.link(); err != nil {
		return nil, err
	}
	return p, nil
}

// source counts and digests what is read, and leaves out a byte order mark.
type source struct {
	r     io.Reader
	max   int64
	n     int64
	sum   hash.Hash
	begun bool
	err   error // of r, or the limit
}

var byteOrderMark = []byte("\uFEFF")

func (s *source) Read(b []byte) (int, error) {
	if s.err != nil {
		return 0, s.err
	}
	if !s.begun {
		s.begun = true
		head := make([]byte, len(byteOrderMark))
		n, err := io.ReadFull(s.r, head)
		if errors.Is(err, io.ErrUnexpectedEOF) {
			err = nil // the next read says io.EOF
		}
		head = head[:n]
		s.count(head)
		if s.err == nil {
			s.err = err
		}
		if s.err != nil {
			return 0, s.err
		}
		if !bytes.Equal(head, byteOrderMark) {
			s.r = io.MultiReader(bytes.NewReader(head), s.r)
			s.n -= int64(n)
			s.sum.Reset()
		}
	}
	n, err := s.r.Read(b)
	s.count(b[:n])
	if s.err == nil {
		s.err = err
	}
	if s.err != nil && !errors.Is(s.err, io.EOF) {
		return 0, s.err
	}
	return n, s.err
}

func (s *source) count(b []byte) {
	s.n += int64(len(b))
	_, _ = s.sum.Write(b) // never fails
	if s.n > s.max {
		s.err = &Error{Msg: fmt.Sprintf("the file has more than %d octets", s.max), Err: ErrLimit}
	}
}

// reader walks through the elements of the file. Every method that is given
// a start element reads up to and including its end.
type reader struct {
	src     *source
	dec     *xml.Decoder
	lim     Limits
	p       *Project
	depth   int
	skipped map[string]int
	seen    map[xml.Name]bool

	components, types, members, tags, values, text int
}

func (d *reader) line() int {
	line, _ := d.dec.InputPos()
	return line
}

func (d *reader) fail(err error, where, format string, args ...any) error {
	return &Error{Line: d.line(), Where: where, Msg: message(format, args...), Err: err}
}

// count adds n to a counter with a limit.
func (d *reader) count(c *int, n, limit int, what string) error {
	if *c += n; *c > limit {
		return d.fail(ErrLimit, "", "more than %d %s", limit, what)
	}
	return nil
}

// next returns the next start or end element or text.
func (d *reader) next() (xml.Token, error) {
	for {
		tok, err := d.dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil, io.EOF
			}
			var limit *Error
			if errors.As(err, &limit) {
				return nil, limit
			}
			if d.src.err != nil && !errors.Is(d.src.err, io.EOF) {
				return nil, fmt.Errorf("l5x: read: %w", d.src.err)
			}
			var syn *xml.SyntaxError
			if errors.As(err, &syn) {
				return nil, &Error{Line: syn.Line, Msg: syn.Msg, Err: ErrSyntax}
			}
			return nil, d.fail(ErrSyntax, "", "%v", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if d.depth++; d.depth > d.lim.Depth {
				return nil, d.fail(ErrLimit, "", "elements nested deeper than %d", d.lim.Depth)
			}
			return t, d.attributes(t)
		case xml.EndElement:
			d.depth--
			return t, nil
		case xml.CharData:
			return t, nil
		case xml.Directive:
			return nil, d.fail(ErrSyntax, "", "a declaration <!...> is not accepted")
		}
	}
}

// attributes refuses an attribute that is given twice, which encoding/xml
// lets through.
func (d *reader) attributes(el xml.StartElement) error {
	if len(el.Attr) > maxAttributes {
		return d.fail(ErrLimit, "", "more than %d attributes", maxAttributes)
	}
	if d.seen == nil {
		d.seen = map[xml.Name]bool{}
	}
	clear(d.seen)
	for _, a := range el.Attr {
		if d.seen[a.Name] {
			return d.fail(ErrSyntax, "", "the attribute %s is given twice", a.Name.Local)
		}
		d.seen[a.Name] = true
	}
	return nil
}

// name returns the name of an element. L5X has no name spaces, so an
// element in one has a name that matches nothing.
func name(el xml.StartElement) string {
	if el.Name.Space != "" {
		return el.Name.Space + ":" + el.Name.Local
	}
	return el.Name.Local
}

// attr returns an attribute, "" when it is absent.
func attr(el xml.StartElement, name string) string {
	v, _ := lookupAttr(el, name)
	return v
}

func lookupAttr(el xml.StartElement, name string) (string, bool) {
	for _, a := range el.Attr {
		if a.Name.Space == "" && a.Name.Local == name {
			return a.Value, true
		}
	}
	return "", false
}

// children calls fn for each element in the current one. With text it
// collects the text between them.
func (d *reader) children(text *strings.Builder, fn func(xml.StartElement) error) error {
	for {
		tok, err := d.next()
		if errors.Is(err, io.EOF) {
			return d.fail(ErrSyntax, "", "the file ends within an element")
		} else if err != nil {
			return err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if err := fn(t); err != nil {
				return err
			}
		case xml.EndElement:
			return nil
		case xml.CharData:
			if text != nil {
				if err := d.count(&d.text, len(t), d.lim.Text, "octets of text"); err != nil {
					return err
				}
				text.Write(t)
			}
		}
	}
}

// skip counts an element and reads past it. What is in it is not counted by
// itself.
func (d *reader) skip(el xml.StartElement) error {
	d.skipName(name(el))
	return d.discard()
}

func (d *reader) skipName(name string) {
	if _, ok := d.skipped[name]; !ok && (len(d.skipped) >= maxSkipped || len(name) > d.lim.NameLength) {
		name = "(other)"
	}
	d.skipped[name]++
}

func (d *reader) discard() error {
	for depth := d.depth; d.depth >= depth; {
		if _, err := d.next(); errors.Is(err, io.EOF) {
			return d.fail(ErrSyntax, "", "the file ends within an element")
		} else if err != nil {
			return err
		}
	}
	return nil
}

// description reads the text of a Description element.
func (d *reader) description(to *string) error {
	var b strings.Builder
	if err := d.children(&b, d.skip); err != nil {
		return err
	}
	*to = strings.TrimSpace(b.String())
	return nil
}

// kept returns an attribute that is kept, within the limit of a name.
func (d *reader) kept(el xml.StartElement, key, where string) (string, error) {
	v := attr(el, key)
	if len(v) > d.lim.NameLength {
		return "", d.fail(ErrLimit, where, "%s has more than %d octets", key, d.lim.NameLength)
	}
	return v, nil
}

// required returns the name of a type, member, tag or program. Its letters
// are checked, because a name with a dot or a bracket could not be told from
// a path.
func (d *reader) required(el xml.StartElement, where string) (string, error) {
	n, err := d.kept(el, "Name", where)
	if err != nil {
		return "", err
	}
	if !validName(n) {
		return "", d.fail(ErrInvalid, where, "%s has no valid name: %q", name(el), n)
	}
	return n, nil
}

// validName accepts letters, digits and the underscore, and the colon that
// the tags and types of modules have.
func validName(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if c != '_' && c != ':' && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

// use returns the role of an element: its own, or that of the element it is
// in. A role other than that of a target is noted: a file with one is not the
// whole of a project.
func (d *reader) use(el xml.StartElement, outer Use) Use {
	switch s, ok := lookupAttr(el, "Use"); {
	case !ok:
		return outer
	case s == "Target":
		return UseTarget
	case s == "Context":
		d.p.context = true
		return UseContext
	default:
		d.p.context = true
		return UseUnspecified
	}
}

func (d *reader) problem(sev Severity, code, where, format string, args ...any) {
	d.p.Problems = append(d.p.Problems, Problem{
		Severity: sev, Code: code, Where: where, Msg: message(format, args...), Line: d.line(),
	})
}

func (d *reader) file() error {
	root, err := d.root()
	if err != nil {
		return err
	}
	for _, a := range []struct {
		to  *string
		key string
	}{
		{&d.p.SchemaRevision, "SchemaRevision"},
		{&d.p.SoftwareRevision, "SoftwareRevision"},
		{&d.p.TargetType, "TargetType"},
		{&d.p.TargetName, "TargetName"},
	} {
		if *a.to, err = d.kept(root, a.key, ""); err != nil {
			return err
		}
	}
	switch s, ok := lookupAttr(root, "ContainsContext"); {
	case s == "true":
		d.p.ContainsContext = Yes
	case s == "false":
		d.p.ContainsContext = No
	case ok:
		d.problem(Warning, ProblemContext, "", "the attribute ContainsContext is %.64q", s)
	default:
		d.problem(Info, ProblemContext, "", "the file does not say whether it contains context")
	}
	if d.p.SchemaRevision != "1.0" {
		return d.fail(ErrUnsupported, "", "%q, not 1.0", d.p.SchemaRevision)
	}
	if !testedRevisions[d.p.SoftwareRevision] {
		d.problem(Info, ProblemRevision, "", "no export of software revision %q was tested", d.p.SoftwareRevision)
	}
	found := false
	err = d.children(nil, func(el xml.StartElement) error {
		if name(el) != "Controller" {
			return d.skip(el)
		}
		if found {
			return d.fail(ErrInvalid, "", "a second element Controller")
		}
		found = true
		return d.controller(el)
	})
	if err != nil {
		return err
	}
	if !found {
		return d.fail(ErrInvalid, "", "no element Controller")
	}
	if d.p.context && d.p.ContainsContext == No {
		d.problem(Warning, ProblemContext, "", "the file says that it contains no context, and has parts that are not marked as a target")
	}
	return d.trailer()
}

// testedRevisions are the software revisions of the exports in testdata/l5x.
var testedRevisions = map[string]bool{"34.01": true, "35.00": true, "36.00": true}

// root returns the root element.
func (d *reader) root() (xml.StartElement, error) {
	for {
		tok, err := d.next()
		if errors.Is(err, io.EOF) {
			return xml.StartElement{}, d.fail(ErrSyntax, "", "no element RSLogix5000Content")
		} else if err != nil {
			return xml.StartElement{}, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if name(t) != "RSLogix5000Content" {
				return t, d.fail(ErrSyntax, "", "the root element is %.64q, not RSLogix5000Content", name(t))
			}
			return t, nil
		case xml.CharData:
			if len(bytes.TrimSpace(t)) > 0 {
				return xml.StartElement{}, d.fail(ErrSyntax, "", "text before the root element")
			}
		}
	}
}

// trailer reads to the end of the file, so that the digest is that of all of
// it.
func (d *reader) trailer() error {
	for {
		tok, err := d.next()
		if errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return err
		}
		if t, ok := tok.(xml.CharData); !ok || len(bytes.TrimSpace(t)) > 0 {
			return d.fail(ErrSyntax, "", "content after the root element")
		}
	}
}

func (d *reader) controller(el xml.StartElement) error {
	c := &d.p.Controller
	c.Line, c.Use = d.line(), d.use(el, UseUnspecified)
	var err error
	if c.Name, err = d.kept(el, "Name", ""); err != nil {
		return err
	}
	if c.Processor, err = d.kept(el, "ProcessorType", ""); err != nil {
		return err
	}
	major, err := d.kept(el, "MajorRev", "")
	if err != nil {
		return err
	}
	minor, err := d.kept(el, "MinorRev", "")
	if err != nil {
		return err
	}
	if major != "" && minor != "" {
		c.Revision = major + "." + minor
	}
	return d.children(nil, func(el xml.StartElement) error {
		u := d.use(el, c.Use)
		switch name(el) {
		case "Description":
			return d.description(&c.Description)
		case "DataTypes":
			return d.each("DataType", func(el xml.StartElement) error { return d.dataType(el, d.use(el, u)) })
		case "Tags":
			return d.each("Tag", func(el xml.StartElement) error {
				return d.tag(el, "", d.use(el, u), &d.p.Tags)
			})
		case "Programs":
			return d.each("Program", func(el xml.StartElement) error { return d.program(el, d.use(el, u)) })
		case "AddOnInstructionDefinitions":
			return d.children(nil, func(el xml.StartElement) error {
				encoded := name(el) == "EncodedData" && attr(el, "EncodedType") == "AddOnInstructionDefinition"
				if name(el) != "AddOnInstructionDefinition" && !encoded {
					return d.skip(el)
				}
				return d.component(el, d.use(el, u), encoded, &d.p.Instructions)
			})
		case "Modules":
			return d.each("Module", func(el xml.StartElement) error {
				return d.component(el, d.use(el, u), false, &d.p.Modules)
			})
		default:
			return d.skip(el)
		}
	})
}

// each calls fn for the elements called want in the current one and skips
// the others.
func (d *reader) each(want string, fn func(xml.StartElement) error) error {
	return d.children(nil, func(el xml.StartElement) error {
		if name(el) != want {
			return d.skip(el)
		}
		return fn(el)
	})
}

// component keeps the name of an element and skips its content.
func (d *reader) component(el xml.StartElement, u Use, encoded bool, to *[]Component) error {
	if err := d.count(&d.components, 1, d.lim.Components, "programs, instructions and modules"); err != nil {
		return err
	}
	n, err := d.kept(el, "Name", "")
	if err != nil {
		return err
	}
	*to = append(*to, Component{Name: n, Use: u, Encoded: encoded, Line: d.line()})
	return d.skip(el)
}

func (d *reader) dataType(el xml.StartElement, u Use) error {
	if err := d.count(&d.types, 1, d.lim.Types, "data types"); err != nil {
		return err
	}
	t := DataType{Use: u, Line: d.line(), members: map[string]int{}}
	var err error
	if t.Name, err = d.required(el, ""); err != nil {
		return err
	}
	if t.Family, err = d.kept(el, "Family", t.Name); err != nil {
		return err
	}
	if t.Class, err = d.kept(el, "Class", t.Name); err != nil {
		return err
	}
	switch {
	case t.Recognized():
	case t.Class == "" || t.Family == "":
		d.problem(Info, ProblemClass, t.Name, "the file does not give the class and the family of the type")
	default:
		d.problem(Warning, ProblemClass, t.Name, "the class %.64q with the family %.64q has no known meaning", t.Class, t.Family)
	}
	err = d.children(nil, func(el xml.StartElement) error {
		switch name(el) {
		case "Description":
			return d.description(&t.Description)
		case "Members":
			return d.each("Member", func(el xml.StartElement) error { return d.member(el, &t) })
		default:
			return d.skip(el)
		}
	})
	if err != nil {
		return err
	}
	d.p.Types = append(d.p.Types, t)
	return nil
}

func (d *reader) member(el xml.StartElement, t *DataType) error {
	if err := d.count(&d.members, 1, d.lim.Members, "members of data types"); err != nil {
		return err
	}
	m := Member{Line: d.line(), Hidden: true}
	var err error
	if m.Name, err = d.required(el, t.Name); err != nil {
		return err
	}
	where := t.Name + "." + m.Name
	switch s, ok := lookupAttr(el, "Hidden"); {
	case !ok || s == "false":
		m.Hidden = false
	case s != "true":
		return d.fail(ErrInvalid, where, "the attribute Hidden is %.64q", s)
	}
	if m.Type, err = d.kept(el, "DataType", where); err != nil {
		return err
	}
	if m.Radix, err = d.kept(el, "Radix", where); err != nil {
		return err
	}
	if m.Type == "" {
		return d.fail(ErrInvalid, where, "no data type")
	}
	if s, ok := lookupAttr(el, "Dimension"); ok {
		if m.Dimension, err = strconv.Atoi(s); err != nil || m.Dimension < 0 || m.Dimension > maxElements {
			return d.fail(ErrInvalid, where, "the dimension %.32q", s)
		}
	}
	if strings.EqualFold(m.Type, "BIT") {
		if m.Host, err = d.kept(el, "Target", where); err != nil {
			return err
		}
		if m.Bit, err = strconv.Atoi(attr(el, "BitNumber")); err != nil || m.Bit < 0 || m.Host == "" || m.Dimension != 0 {
			return d.fail(ErrInvalid, where, "a BIT without its host member and bit number")
		}
	}
	m.Access = d.access(el, where)
	if _, ok := t.members[fold(m.Name)]; ok {
		return d.fail(ErrInvalid, where, "the name is used twice in the type")
	}
	t.members[fold(m.Name)] = len(t.Members)
	err = d.children(nil, func(el xml.StartElement) error {
		if name(el) == "Description" {
			return d.description(&m.Description)
		}
		return d.skip(el)
	})
	t.Members = append(t.Members, m)
	return err
}

// access reads the attribute ExternalAccess. Its absence is no Read/Write.
func (d *reader) access(el xml.StartElement, where string) Access {
	v, ok := lookupAttr(el, "ExternalAccess")
	switch v {
	case "Read/Write":
		return AccessReadWrite
	case "Read Only":
		return AccessReadOnly
	case "None":
		return AccessNone
	}
	if !ok {
		d.problem(Info, ProblemAccess, where, "the file does not give the external access")
	} else {
		d.problem(Warning, ProblemAccess, where, "the external access %.64q has no known meaning", v)
	}
	return AccessUnknown
}

func (d *reader) program(el xml.StartElement, u Use) error {
	if err := d.count(&d.components, 1, d.lim.Components, "programs, instructions and modules"); err != nil {
		return err
	}
	pr := Program{Use: u, Line: d.line()}
	var err error
	if pr.Name, err = d.required(el, ""); err != nil {
		return err
	}
	if code, why := class(el, "program"); code != "" {
		return d.exclude(pr.Name, "", code, why)
	}
	err = d.children(nil, func(el xml.StartElement) error {
		switch name(el) {
		case "Description":
			return d.description(&pr.Description)
		case "Tags":
			return d.each("Tag", func(el xml.StartElement) error {
				return d.tag(el, pr.Name, d.use(el, u), &pr.Tags)
			})
		case "Routines":
			return d.children(nil, d.skip)
		default:
			return d.skip(el)
		}
	})
	if err != nil {
		return err
	}
	d.p.Programs = append(d.p.Programs, pr)
	return nil
}

// class returns the code and the reason of a tag or program that is left out
// because of its class, "" if it is not. A project without safety does not write the attribute.
func class(el xml.StartElement, what string) (code, why string) {
	switch s, ok := lookupAttr(el, "Class"); {
	case !ok || s == "Standard":
		return "", ""
	case s == "Safety":
		return ExcludedSafety, "a safety " + what
	default:
		return ExcludedClass, fmt.Sprintf("the class %.64q has no known meaning", s)
	}
}

// exclude lists a tag or program that is left out and reads past it. Its name
// stays taken: link compares it with those that are kept.
func (d *reader) exclude(program, tag, code, reason string) error {
	full := scoped(program, tag)
	if _, ok := d.p.excluded[fold(full)]; ok {
		return d.fail(ErrInvalid, full, "the name is used twice in its scope")
	}
	d.p.Excluded = append(d.p.Excluded, Exclusion{Name: full, Code: code, Reason: reason, Line: d.line()})
	d.p.excluded[fold(full)] = reason
	return d.discard()
}

func (d *reader) tag(el xml.StartElement, program string, u Use, to *[]Tag) error {
	if err := d.count(&d.tags, 1, d.lim.Tags, "tags"); err != nil {
		return err
	}
	t := Tag{Use: u, Line: d.line()}
	var err error
	if t.Name, err = d.required(el, scoped(program, "")); err != nil {
		return err
	}
	where := scoped(program, t.Name)
	if code, why := class(el, "tag"); code != "" {
		return d.exclude(program, t.Name, code, why)
	}
	switch kind := attr(el, "TagType"); kind {
	case "Base":
	case "Alias":
		t.Kind = TagAlias
	case "Produced":
		t.Kind = TagProduced
	case "Consumed":
		t.Kind = TagConsumed
	default:
		return d.exclude(program, t.Name, ExcludedTagType, fmt.Sprintf("the tag type %.64q has no known meaning", kind))
	}
	for _, a := range []struct {
		to  *string
		key string
	}{{&t.Type, "DataType"}, {&t.Radix, "Radix"}, {&t.AliasFor, "AliasFor"}} {
		if *a.to, err = d.kept(el, a.key, where); err != nil {
			return err
		}
	}
	if t.Kind == TagAlias && t.AliasFor == "" || t.Kind != TagAlias && t.Type == "" {
		return d.fail(ErrInvalid, where, "neither a data type nor the target of an alias")
	}
	if s, ok := lookupAttr(el, "Dimensions"); ok {
		if t.Dims, ok = dimensions(s, " "); !ok {
			return d.fail(ErrInvalid, where, "the dimensions %.64q", s)
		}
	}
	t.Access = d.access(el, where)
	switch s, ok := lookupAttr(el, "Constant"); {
	case s == "true":
		t.Constant = Yes
	case s == "false":
		t.Constant = No
	case ok:
		d.problem(Warning, ProblemConstant, where, "the attribute Constant is %.64q", s)
	}
	usage, err := d.kept(el, "Usage", where)
	if err != nil {
		return err
	}
	switch t.Usage = Usage(usage); {
	case t.Usage.stores(program):
	case program == "":
		d.problem(Warning, ProblemUsage, where, "the usage %.64q of a tag of the controller has no known meaning", usage)
	case t.Usage == UsageInOut:
		d.problem(Info, ProblemUsage, where, "an InOut parameter stands for a tag that is not read")
	default:
		d.problem(Warning, ProblemUsage, where, "the usage %.64q has no known meaning", usage)
	}
	var v valueReader
	err = d.children(nil, func(el xml.StartElement) error {
		switch name(el) {
		case "Description":
			return d.description(&t.Description)
		case "Data":
			return d.data(el, &v)
		default:
			return d.skip(el)
		}
	})
	if err != nil {
		return err
	}
	t.Value = v.result()
	*to = append(*to, t)
	return nil
}

// maxElements bounds the elements an array may declare. Nothing is
// allocated for what is only declared.
const maxElements = 1<<31 - 1

// dimensions reads one to three dimensions, separated by sep. The product is
// within maxElements.
func dimensions(s, sep string) ([]int, bool) {
	parts := strings.Split(s, sep)
	if len(parts) > 3 {
		return nil, false
	}
	dims, total := make([]int, len(parts)), int64(1)
	for i, f := range parts {
		n, err := strconv.ParseUint(f, 10, 31)
		if err != nil || n == 0 {
			return nil, false
		}
		dims[i] = int(n)
		if total *= int64(n); total > maxElements {
			return nil, false
		}
	}
	return dims, true
}
