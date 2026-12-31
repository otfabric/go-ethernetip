// SPDX-License-Identifier: MIT

package logixsnapshot

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// The two states of [Snapshot.ChangesTold] in a file.
const (
	changesNone    = "none"
	changesNotTold = "not-told"
)

// Parse reads a file. It accepts exactly what [Snapshot.Write] writes, white
// space aside: a file with a field more, twice or in another place, or with a
// value in another form, is an [ErrFormat]. The input is not trusted, and is read
// up to [MaxFile] octets.
func Parse(r io.Reader) (*Snapshot, error) {
	in, err := io.ReadAll(io.LimitReader(r, MaxFile+1))
	if err != nil {
		return nil, fmt.Errorf("logixsnapshot: %w", err)
	}
	if len(in) > MaxFile {
		return nil, fmt.Errorf("%w: a file of more than %d octets", ErrLimit, MaxFile)
	}
	d := &decoder{in: json.NewDecoder(bytes.NewReader(in))}
	d.in.UseNumber()
	s := d.snapshot()
	if d.err == nil {
		if _, err := d.in.Token(); err != io.EOF {
			d.fail(ErrFormat, "something follows the snapshot")
		}
	}
	if d.err != nil {
		return nil, d.err
	}
	// What was read, written again, is what was there: nothing was passed
	// over, and nothing has two forms.
	out, err := s.encode()
	if err != nil {
		return nil, err
	}
	var was, is bytes.Buffer
	if err := json.Compact(&was, in); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFormat, err)
	}
	if err := json.Compact(&is, out); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFormat, err)
	}
	if !bytes.Equal(was.Bytes(), is.Bytes()) {
		return nil, fmt.Errorf("%w: not in the form of version %d: %s", ErrFormat, Version, firstDifference(was.Bytes(), is.Bytes()))
	}
	return s, nil
}

// firstDifference shows where two texts part.
func firstDifference(was, is []byte) string {
	i := 0
	for i < len(was) && i < len(is) && was[i] == is[i] {
		i++
	}
	cut := func(b []byte) []byte { return b[max(0, i-20):min(len(b), i+20)] }
	return fmt.Sprintf("%q is %q", cut(was), cut(is))
}

// decoder reads the tokens of a file in the order in which they are written.
// After the first error it reads nothing more.
type decoder struct {
	in   *json.Decoder
	next json.Token
	held bool
	err  error

	types   map[string]*Type
	members int
	values  int
}

func (d *decoder) fail(sentinel error, format string, args ...any) {
	if d.err == nil {
		d.err = fmt.Errorf("%w: at octet %d: %s", sentinel, d.in.InputOffset(), fmt.Sprintf(format, args...))
	}
}

// peek returns the next token, nil after an error.
func (d *decoder) peek() json.Token {
	if d.err != nil {
		return nil
	}
	if !d.held {
		t, err := d.in.Token()
		if err != nil {
			d.fail(ErrFormat, "%v", err)
			return nil
		}
		d.next, d.held = t, true
	}
	return d.next
}

func (d *decoder) take() json.Token {
	t := d.peek()
	d.held = false
	return t
}

func (d *decoder) delim(want json.Delim) {
	if t := d.take(); d.err == nil && t != want {
		d.fail(ErrFormat, "%v instead of %v", t, want)
	}
}

// is takes the next token when it is want.
func (d *decoder) is(want json.Token) bool {
	if d.peek() != want || d.err != nil {
		return false
	}
	d.held = false
	return true
}

func (d *decoder) key(name string) {
	if t := d.take(); d.err == nil && t != name {
		d.fail(ErrFormat, "%.40q instead of %q", fmt.Sprint(t), name)
	}
}

func (d *decoder) text(key string) string {
	d.key(key)
	s, ok := d.take().(string)
	if !ok {
		d.fail(ErrFormat, "%s is no text", key)
	}
	return s
}

// number reads a number of at most so many bits.
func (d *decoder) number(key string, bits int) uint64 {
	d.key(key)
	n, _ := d.take().(json.Number)
	u, err := strconv.ParseUint(n.String(), 10, bits)
	if err != nil {
		d.fail(ErrFormat, "%s is no number of %d bits", key, bits)
	}
	return u
}

// hexadecimal reads a text such as "0x0F".
func (d *decoder) hexadecimal(key string, bits int) uint64 {
	s := d.text(key)
	digits, ok := strings.CutPrefix(s, "0x")
	u, err := strconv.ParseUint(digits, 16, bits)
	if !ok || err != nil {
		d.fail(ErrFormat, "%s is no hexadecimal number of %d bits", key, bits)
	}
	return u
}

func (d *decoder) time(key string) time.Time {
	s := d.text(key)
	t, err := time.Parse(timeLayout, s)
	if err != nil {
		d.fail(ErrFormat, "%s is no time", key)
	}
	return t
}

func (d *decoder) boolean(key string) bool {
	d.key(key)
	b, ok := d.take().(bool)
	if !ok {
		d.fail(ErrFormat, "%s is neither true nor false", key)
	}
	return b
}

func (d *decoder) snapshot() *Snapshot {
	s := &Snapshot{}
	d.delim('{')
	if f := d.text("format"); f != Format {
		d.fail(ErrFormat, "the format is %.40q", f)
	}
	if v := d.number("version", 32); d.err == nil && v != Version {
		d.fail(ErrVersion, "version %d, and %d is known", v, Version)
	}
	s.Started, s.Finished = d.time("started"), d.time("finished")
	s.ChangesTold = d.text("changes") == changesNone
	if d.peek() == "controller" {
		s.Controller = d.controller()
	}
	if d.is("project") {
		d.delim('{')
		s.Project = &Project{Fingerprint: d.text("fingerprint"), Complete: d.boolean("complete")}
		d.delim('}')
	}
	d.key("types")
	d.delim('[')
	for d.err == nil && !d.is(json.Delim(']')) {
		if len(s.Types) == MaxTypes {
			d.fail(ErrLimit, "more than %d types", MaxTypes)
		}
		s.Types = append(s.Types, d.typ())
	}
	d.types = s.typeMap()
	d.key("tags")
	d.delim('[')
	for d.err == nil && !d.is(json.Delim(']')) {
		if len(s.Tags) == MaxTags {
			d.fail(ErrLimit, "more than %d tags", MaxTags)
		}
		s.Tags = append(s.Tags, d.tag())
	}
	d.delim('}')
	return s
}

func (d *decoder) controller() *Controller {
	d.key("controller")
	d.delim('{')
	c := &Controller{}
	c.Vendor = uint16(d.number("vendor", 16) & 0xFFFF)
	c.DeviceType = uint16(d.number("device_type", 16) & 0xFFFF)
	c.ProductCode = uint16(d.number("product_code", 16) & 0xFFFF)
	c.Major, c.Minor = uint8(d.number("major", 8)&0xFF), uint8(d.number("minor", 8)&0xFF)
	c.Serial = uint32(d.hexadecimal("serial", 32) & 0xFFFFFFFF)
	c.Name = d.text("name")
	d.delim('}')
	return c
}

func (d *decoder) typ() Type {
	d.delim('{')
	t := Type{Name: d.text("name")}
	d.key("members")
	d.delim('[')
	for d.err == nil && !d.is(json.Delim(']')) {
		if d.members++; d.members > MaxMembers {
			d.fail(ErrLimit, "more than %d members", MaxMembers)
		}
		d.delim('{')
		m := Member{Name: d.text("name"), Type: d.text("type")}
		if d.peek() == "elements" {
			m.Elements = int(d.number("elements", 31) & 0x7FFFFFFF)
		}
		d.delim('}')
		t.Members = append(t.Members, m)
	}
	d.delim('}')
	return t
}

func (d *decoder) tag() Tag {
	d.delim('{')
	t := Tag{Name: d.text("name")}
	if d.peek() == "type" {
		t.Type = d.text("type")
	}
	if d.is("dims") {
		d.delim('[')
		for d.err == nil && !d.is(json.Delim(']')) {
			n, _ := d.take().(json.Number)
			x, err := strconv.ParseUint(n.String(), 10, 31)
			if err != nil || len(t.Dims) == 3 {
				d.fail(ErrFormat, "the dimensions")
			}
			t.Dims = append(t.Dims, int(x&0x7FFFFFFF))
		}
	}
	access := d.text("access")
	known := false
	for a, name := range accessNames {
		if name == access {
			t.Access, known = a, true
		}
	}
	if !known {
		d.fail(ErrFormat, "the access %.40q", access)
	}
	t.From, t.To = d.time("from"), d.time("to")
	if d.is("project") {
		d.delim('{')
		t.Project = &TagProject{Outcome: d.text("outcome")}
		d.key("codes")
		d.delim('[')
		for d.err == nil && !d.is(json.Delim(']')) {
			c, ok := d.take().(string)
			if !ok || len(t.Project.Codes) == maxCodes {
				d.fail(ErrFormat, "the codes")
			}
			t.Project.Codes = append(t.Project.Codes, c)
		}
		d.delim('}')
	}
	d.key("value")
	t.Value = d.value(t.Type, elements(t.Dims), 0)
	d.delim('}')
	return t
}

// maxCodes is above the number of codes that a comparison has.
const maxCodes = 256

// value reads n elements of a type, or a single value when n is 0.
func (d *decoder) value(typ string, n, depth int) Value {
	if d.values++; d.values > MaxValues {
		d.fail(ErrLimit, "more than %d values", MaxValues)
	}
	if depth > 2*maxNesting+2 {
		d.fail(ErrFormat, "structures nested more than %d deep", maxNesting)
	}
	if d.is(json.Delim('{')) {
		if d.is("$unreadable") {
			return d.unreadable()
		}
		return d.structure(typ, n, depth)
	}
	if n > 0 {
		d.delim('[')
		v := Value{Parts: make([]Value, 0, min(n, 1024))}
		for d.err == nil && !d.is(json.Delim(']')) {
			if len(v.Parts) == cap(v.Parts) && len(v.Parts) < n {
				// Twice what was read, and never more than there can be: append
				// alone would copy a long array many times.
				more := make([]Value, len(v.Parts), min(n, 2*len(v.Parts)))
				copy(more, v.Parts)
				v.Parts = more
			}
			v.Parts = append(v.Parts, d.value(typ, 0, depth+1))
		}
		return v
	}
	switch t := d.take().(type) {
	case string:
		if d.err == nil && bare(typ) {
			d.fail(ErrFormat, "a text for %s", typ)
		}
		return Value{Text: t}
	case json.Number:
		if d.err == nil && !bare(typ) {
			d.fail(ErrFormat, "a number for %.40q", typ)
		}
		return Value{Text: t.String()}
	case bool:
		return Value{Text: strconv.FormatBool(t)}
	default:
		d.fail(ErrFormat, "%v for a value", t)
		return Value{}
	}
}

// structure reads the members of a structure, whose brace was read.
func (d *decoder) structure(typ string, n, depth int) Value {
	t := d.types[fold(typ)]
	if t == nil || n > 0 {
		d.fail(ErrFormat, "a structure for %.40q", typ)
		return Value{}
	}
	v := Value{Parts: make([]Value, 0, min(len(t.Members), 1024))}
	for _, m := range t.Members {
		if d.key(m.Name); d.err != nil {
			return Value{}
		}
		v.Parts = append(v.Parts, d.value(m.Type, m.Elements, depth+1))
	}
	d.delim('}')
	return v
}

func (d *decoder) unreadable() Value {
	u := &Unreadable{}
	code, ok := d.take().(string)
	if !ok {
		d.fail(ErrFormat, "$unreadable is no text")
	}
	u.Code = code
	if d.peek() == "status" {
		u.Status = uint8(d.hexadecimal("status", 8) & 0xFF)
	}
	if d.peek() == "extended" {
		u.Extended = uint16(d.hexadecimal("extended", 16) & 0xFFFF)
	}
	d.delim('}')
	return Value{Unreadable: u}
}
