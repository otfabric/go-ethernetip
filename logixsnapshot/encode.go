// SPDX-License-Identifier: MIT

package logixsnapshot

import (
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/otfabric/go-ethernetip/logix"
)

// timeLayout is the one form of a time.
const timeLayout = "2006-01-02T15:04:05.000000Z"

var accessNames = map[logix.ExternalAccess]string{
	logix.AccessReadWrite: "read-write", logix.AccessReadOnly: "read-only", logix.AccessNone: "none", logix.AccessUnknown: "unknown",
}

var projectOutcomes = []string{"compatible", "incompatible", "indeterminate", outcomeExcluded, outcomeNotDeclared}

// Write writes the snapshot as a file, which [Parse] reads again as the same
// snapshot. One that is not in order, whose values do not fit their types or
// whose times are not in order for example, is an [ErrFormat], and one above a
// limit an [ErrLimit]: then nothing is written.
func (s *Snapshot) Write(w io.Writer) error {
	b, err := s.encode()
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

// encoder writes the one text of a snapshot, and finds what is not in order on
// the way.
type encoder struct {
	b      text
	types  map[string]*Type
	values int
	err    error
}

// text is what an encoder writes: the octets, or only how many when it checks a
// snapshot that is not to be written.
type text struct {
	b     []byte
	n     int
	check bool
}

func (t *text) str(s string) {
	t.n += len(s)
	if !t.check {
		t.b = append(t.b, s...)
	}
}

func (t *text) octet(c byte) {
	t.n++
	if !t.check {
		t.b = append(t.b, c)
	}
}

func (e *encoder) fail(sentinel error, format string, args ...any) {
	if e.err == nil {
		e.err = fmt.Errorf("%w: %s", sentinel, fmt.Sprintf(format, args...))
	}
}

func (e *encoder) line(depth int, parts ...string) {
	e.b.octet('\n')
	for range depth {
		e.b.str("  ")
	}
	for _, p := range parts {
		e.b.str(p)
	}
}

// quote writes a text of printable ASCII as a JSON string.
func (e *encoder) quote(s string) string {
	for i := range len(s) {
		if s[i] < 0x20 || s[i] > 0x7E {
			e.fail(ErrFormat, "%q is not printable ASCII", s)
			return `""`
		}
	}
	return `"` + strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), `"`, `\"`) + `"`
}

func (e *encoder) time(t time.Time) string {
	u := t.UTC()
	if y := u.Year(); y < 1 || y > 9999 {
		e.fail(ErrFormat, "the year %d", y)
	}
	return `"` + u.Format(timeLayout) + `"`
}

func (s *Snapshot) encode() ([]byte, error) { return s.text(false) }

// valid tells whether Write takes the snapshot.
func (s *Snapshot) valid() error {
	_, err := s.text(true)
	return err
}

func (s *Snapshot) text(check bool) ([]byte, error) {
	e := &encoder{types: s.typeMap(), b: text{check: check}}
	e.check(s)
	e.b.str("{")
	e.line(1, `"format": "`, Format, `",`)
	e.line(1, `"version": `, strconv.Itoa(Version), `,`)
	e.line(1, `"started": `, e.time(s.Started), `,`)
	e.line(1, `"finished": `, e.time(s.Finished), `,`)
	changes := changesNotTold
	if s.ChangesTold {
		changes = changesNone
	}
	e.line(1, `"changes": "`, changes, `",`)
	if c := s.Controller; c != nil {
		if b, _, ok := unescape(c.Name); !ok || escape(b) != c.Name {
			e.fail(ErrFormat, "the product name %q", c.Name)
		}
		e.line(1, fmt.Sprintf(`"controller": {"vendor": %d, "device_type": %d, "product_code": %d, "major": %d, "minor": %d, "serial": "0x%08X", "name": %s},`,
			c.Vendor, c.DeviceType, c.ProductCode, c.Major, c.Minor, c.Serial, e.quote(c.Name)))
	}
	if p := s.Project; p != nil {
		if version, sum, ok := strings.Cut(p.Fingerprint, ":"); !ok || version == "" || sum == "" {
			e.fail(ErrFormat, "the fingerprint %.80q", p.Fingerprint)
		}
		e.line(1, fmt.Sprintf(`"project": {"fingerprint": %s, "complete": %t},`, e.quote(p.Fingerprint), p.Complete))
	}
	e.line(1, `"types": [`)
	for i := range s.Types {
		e.typ(&s.Types[i], i == len(s.Types)-1)
	}
	if len(s.Types) > 0 {
		e.line(1)
	}
	e.b.str("],")
	e.line(1, `"tags": [`)
	for i := range s.Tags {
		e.tag(&s.Tags[i], i == len(s.Tags)-1)
	}
	e.line(1, "]")
	e.line(0, "}\n")
	if e.err == nil && e.b.n > MaxFile {
		e.fail(ErrLimit, "a file of %d octets", e.b.n)
	}
	return e.b.b, e.err
}

// check looks at what is to be in order before the text is written.
func (e *encoder) check(s *Snapshot) {
	switch {
	case len(s.Tags) == 0:
		e.fail(ErrFormat, "no tag")
	case len(s.Tags) > MaxTags:
		e.fail(ErrLimit, "%d tags", len(s.Tags))
	case len(s.Types) > MaxTypes:
		e.fail(ErrLimit, "%d types", len(s.Types))
	}
	for i := 1; i < len(s.Tags); i++ {
		if fold(s.Tags[i-1].Name) >= fold(s.Tags[i].Name) {
			e.fail(ErrFormat, "the tag %q is not in order, or twice", s.Tags[i].Name)
		}
	}
	started, finished := inFile(s.Started), inFile(s.Finished)
	if finished.Before(started) {
		e.fail(ErrFormat, "finished at %v, before it started at %v", finished, started)
	}
	for i := range s.Tags {
		t := &s.Tags[i]
		if !isTagName(t.Name) {
			e.fail(ErrFormat, "a tag with the name %.80q", t.Name)
		}
		if from, to := inFile(t.From), inFile(t.To); from.Before(started) || to.Before(from) || finished.Before(to) {
			e.fail(ErrFormat, "%q was read from %v to %v, and the snapshot is from %v to %v", t.Name, from, to, started, finished)
		}
		if (t.Project == nil) != (s.Project == nil) {
			e.fail(ErrFormat, "a project is noted for the snapshot or for %q, and not for both", t.Name)
		}
	}
	members := 0
	for i := range s.Types {
		t := &s.Types[i]
		members += len(t.Members)
		if i > 0 && fold(s.Types[i-1].Name) >= fold(t.Name) {
			e.fail(ErrFormat, "the type %q is not in order, or twice", t.Name)
		}
		if taken(t.Name) {
			e.fail(ErrFormat, "a structure with the name %q", t.Name)
		}
		seen := make(map[string]bool, len(t.Members))
		for _, m := range t.Members {
			if !isName(m.Name) || seen[fold(m.Name)] || m.Elements < 0 || m.Elements > maxNumber || m.Elements > 0 && m.Type == typeDWORD {
				e.fail(ErrFormat, "the member %q of %q", m.Name, t.Name)
			}
			seen[fold(m.Name)] = true
			if !e.known(m.Type) {
				e.fail(ErrFormat, "the type %q of %q.%q is not there", m.Type, t.Name, m.Name)
			}
		}
	}
	if members > MaxMembers {
		e.fail(ErrLimit, "%d members", members)
	}
	depth := map[string]int{}
	for i := range s.Types {
		if e.err == nil && e.depth(&s.Types[i], depth) > maxNesting {
			e.fail(ErrFormat, "structures nested more than %d deep, or %q in itself", maxNesting, s.Types[i].Name)
		}
	}
	if e.err == nil {
		e.used(s)
	}
}

// known reports whether a type has a form or is among the types, by the name
// that it has there.
func (e *encoder) known(typ string) bool {
	if single(typ) {
		return true
	}
	t := e.types[fold(typ)]
	return t != nil && t.Name == typ
}

// used fails for a structure that no tag is made of. It would be a second text
// for one state.
func (e *encoder) used(s *Snapshot) {
	seen := make(map[string]bool, len(s.Types))
	var walk func(typ string)
	walk = func(typ string) {
		key := fold(typ)
		if t := e.types[key]; t != nil && !seen[key] {
			seen[key] = true
			for i := range t.Members {
				walk(t.Members[i].Type)
			}
		}
	}
	for i := range s.Tags {
		walk(s.Tags[i].Type)
	}
	for i := range s.Types {
		if !seen[fold(s.Types[i].Name)] {
			e.fail(ErrFormat, "no tag has the type %q", s.Types[i].Name)
		}
	}
}

// inFile is what a file says of a time. The reading of a steady clock that a
// time.Time may have is not in it, and must not decide what is earlier.
func inFile(t time.Time) time.Time { return t.UTC().Truncate(time.Microsecond) }

// isTagName reports whether s is the name of a tag, element or member in the
// one form that nameOf gives it.
func isTagName(s string) bool {
	if len(s) > maxName {
		return false
	}
	p, err := logix.ParseTag(s)
	return err == nil && p.Bit < 0 && nameOf(p.Path) == s
}

// depth returns how deep structures are nested in t: more than maxNesting for
// one that contains itself. Each type is looked at once.
func (e *encoder) depth(t *Type, done map[string]int) int {
	key := fold(t.Name)
	if d, ok := done[key]; ok {
		return d
	}
	done[key] = maxNesting + 1 // while its members are looked at
	d := 1
	for _, m := range t.Members {
		if !single(m.Type) {
			d = max(d, 1+e.depth(e.types[fold(m.Type)], done))
		}
	}
	done[key] = d
	return d
}

// isName reports whether s can be a name of a member.
func isName(s string) bool {
	if s == "" || len(s) > maxMember || s[0] >= '0' && s[0] <= '9' {
		return false
	}
	return !strings.ContainsFunc(s, func(r rune) bool {
		return r != '_' && (r < '0' || r > '9') && (r < 'A' || r > 'Z') && (r < 'a' || r > 'z')
	})
}

func comma(last bool) string {
	if last {
		return ""
	}
	return ","
}

func (e *encoder) typ(t *Type, last bool) {
	e.line(2, `{"name": `, e.quote(t.Name), `, "members": [`)
	for i, m := range t.Members {
		e.line(3, `{"name": `, e.quote(m.Name), `, "type": `, e.quote(m.Type))
		if m.Elements > 0 {
			e.b.str(`, "elements": ` + strconv.Itoa(m.Elements))
		}
		e.b.str("}" + comma(i == len(t.Members)-1))
	}
	if len(t.Members) > 0 {
		e.line(2)
	}
	e.b.str("]}" + comma(last))
}

// valueDepth is how far the value of a tag is indented.
const valueDepth = 3

func (e *encoder) tag(t *Tag, last bool) {
	e.line(2, "{")
	e.line(3, `"name": `, e.quote(t.Name), ",")
	if t.Type != "" {
		e.line(3, `"type": `, e.quote(t.Type), ",")
		if !e.known(t.Type) {
			e.fail(ErrFormat, "the type %q of %q is not there", t.Type, t.Name)
		}
	} else if t.Value.Unreadable == nil || t.Dims != nil {
		e.fail(ErrFormat, "%q has no type", t.Name)
	}
	if t.Dims != nil {
		if t.Type == typeDWORD {
			e.fail(ErrFormat, "%q is an array of DWORD, which is one of BOOL", t.Name)
		}
		if len(t.Dims) == 0 || len(t.Dims) > 3 || slices.Min(t.Dims) < 1 || slices.Max(t.Dims) > maxNumber {
			e.fail(ErrFormat, "the dimensions %v of %q", t.Dims, t.Name)
		}
		e.line(3, `"dims": `, strings.ReplaceAll(fmt.Sprint(t.Dims), " ", ", "), ",")
	}
	access, ok := accessNames[t.Access]
	if !ok {
		e.fail(ErrFormat, "the access %d of %q", t.Access, t.Name)
	}
	e.line(3, `"access": "`, access, `",`)
	e.line(3, `"from": `, e.time(t.From), ",")
	e.line(3, `"to": `, e.time(t.To), ",")
	if p := t.Project; p != nil {
		if !slices.Contains(projectOutcomes, p.Outcome) || p.Outcome == outcomeNotDeclared && len(p.Codes) > 0 {
			e.fail(ErrFormat, "the outcome of the project for %q", t.Name)
		}
		if len(p.Codes) > maxCodes {
			e.fail(ErrLimit, "%d codes of the project for %q", len(p.Codes), t.Name)
		}
		for i, c := range p.Codes {
			if c == "" || i > 0 && p.Codes[i-1] >= c {
				e.fail(ErrFormat, "the codes of the project for %q are not in order, or one is there twice or empty", t.Name)
			}
		}
		codes := make([]string, len(p.Codes))
		for i, c := range p.Codes {
			codes[i] = e.quote(c)
		}
		e.line(3, `"project": {"outcome": `, e.quote(p.Outcome), `, "codes": [`, strings.Join(codes, ", "), `]},`)
	}
	if u := t.Value.Unreadable; u != nil && ofTag(u.Code) && (t.Type != "" || u.Code == CodeNotListed && t.Access != logix.AccessUnknown) {
		e.fail(ErrFormat, "%q is %s, and has a type or an access", t.Name, u.Code)
	} else if u != nil && u.Code == CodeMismatch && t.Type == "" {
		e.fail(ErrFormat, "%q is of another type than it has, and has none", t.Name)
	}
	e.b.str("\n      \"value\": ")
	if e.err == nil {
		e.value(&where{name: t.Name}, t.Type, elements(t.Dims), &t.Value, valueDepth)
	}
	e.line(2, "}", comma(last))
}

// where is the place of a value. Its name is put together only when it is
// written: there can be many values, with long names.
type where struct {
	up   *where
	name string
	i    int // the element of an array of dims, when it has them
	dims []int
}

func (w *where) String() string {
	switch {
	case w.up == nil:
		return w.name
	case w.dims != nil:
		return w.up.String() + indexOf(w.i, w.dims)
	default:
		return w.up.String() + "." + w.name
	}
}

// times is a product, or a number above every limit: it is calculated without
// overflow where an int has 32 bits.
func times(a, b int) int {
	return int(min(int64(min(a, MaxValues+1))*int64(min(b, MaxValues+1)), MaxValues+1))
}

// elements is the number of elements of an array, 0 for a single value. It
// stops at a number that is above every limit.
func elements(dims []int) int {
	if len(dims) == 0 {
		return 0
	}
	n := 1
	for _, d := range dims {
		if d < 1 {
			break
		}
		n = times(n, d)
	}
	return n
}

// value writes v, of n elements of the type or a single one when n is 0. The
// types were checked: they do not contain themselves.
func (e *encoder) value(at *where, typ string, n int, v *Value, depth int) {
	if e.values++; e.values > MaxValues {
		e.fail(ErrLimit, "more than %d values", MaxValues)
	}
	if e.err != nil {
		return
	}
	t := e.types[fold(typ)]
	switch {
	case v.Unreadable != nil:
		e.unreadable(at, v, depth > valueDepth)
	case n > 0:
		if len(v.Parts) != n || v.Text != "" {
			e.fail(ErrFormat, "%s has %d elements of %d", at, len(v.Parts), n)
			return
		}
		if typ == typeBOOL && n%32 != 0 {
			e.fail(ErrFormat, "%s has %d BOOLs, and a controller has them in words of 32", at, n)
			return
		}
		e.b.str("[")
		for i := range v.Parts {
			if !single(typ) {
				e.line(depth + 1)
			}
			e.value(at, typ, 0, &v.Parts[i], depth+1)
			if i < n-1 {
				e.b.str(comma(false))
				if single(typ) {
					e.b.str(" ")
				}
			}
		}
		if !single(typ) {
			e.line(depth)
		}
		e.b.str("]")
	case single(typ):
		switch {
		case v.Parts != nil || !validText(typ, v.Text):
			e.fail(ErrFormat, "%s has the value %q for %s", at, v.Text, typ)
		case bare(typ):
			e.b.str(v.Text)
		default:
			e.b.str(e.quote(v.Text))
		}
	case t == nil || v.Parts == nil || len(v.Parts) != len(t.Members) || v.Text != "":
		e.fail(ErrFormat, "%s does not have the members of %s", at, typ)
	default:
		e.b.str("{")
		for i, m := range t.Members {
			e.line(depth+1, e.quote(m.Name), ": ")
			e.value(&where{up: at, name: m.Name}, m.Type, m.Elements, &v.Parts[i], depth+1)
			e.b.str(comma(i == len(t.Members)-1))
		}
		if len(t.Members) > 0 {
			e.line(depth)
		}
		e.b.str("}")
	}
}

// ofTag reports whether a reason is one for a tag, and not for a part of its
// value.
func ofTag(code string) bool {
	return code == CodeNotListed || code == CodeNoMember || code == CodeSystem
}

func (e *encoder) unreadable(at *where, v *Value, part bool) {
	u := v.Unreadable
	if part && ofTag(u.Code) {
		e.fail(ErrFormat, "a part of %s is %s, which only a tag can be", at, u.Code)
	}
	refused := u.Code == CodeRefused
	if !slices.Contains(unreadableCodes, u.Code) || v.Parts != nil || v.Text != "" || refused != (u.Status != 0) || !refused && u.Extended != 0 {
		e.fail(ErrFormat, "%s is unreadable for %+v", at, *u)
	}
	e.b.str(`{"$unreadable": ` + e.quote(u.Code))
	if refused {
		e.b.str(fmt.Sprintf(`, "status": "0x%02X"`, u.Status))
	}
	if u.Extended != 0 {
		e.b.str(fmt.Sprintf(`, "extended": "0x%04X"`, u.Extended))
	}
	e.b.str("}")
}
