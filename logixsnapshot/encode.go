// SPDX-License-Identifier: MIT

package logixsnapshot

import (
	"bytes"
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

// Write writes the snapshot as a file. A snapshot that is not in order, whose
// values do not fit their types for example, is an [ErrFormat], and one above a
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
	b      bytes.Buffer
	types  map[string]*Type
	values int
	err    error
}

func (e *encoder) fail(sentinel error, format string, args ...any) {
	if e.err == nil {
		e.err = fmt.Errorf("%w: %s", sentinel, fmt.Sprintf(format, args...))
	}
}

func (e *encoder) line(depth int, parts ...string) {
	e.b.WriteByte('\n')
	for range depth {
		e.b.WriteString("  ")
	}
	for _, p := range parts {
		e.b.WriteString(p)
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

func (s *Snapshot) encode() ([]byte, error) {
	e := &encoder{types: s.typeMap()}
	e.check(s)
	e.b.WriteString("{")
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
		e.line(1, fmt.Sprintf(`"project": {"fingerprint": %s, "complete": %t},`, e.quote(p.Fingerprint), p.Complete))
	}
	e.line(1, `"types": [`)
	for i := range s.Types {
		e.typ(&s.Types[i], i == len(s.Types)-1)
	}
	if len(s.Types) > 0 {
		e.line(1)
	}
	e.b.WriteString("],")
	e.line(1, `"tags": [`)
	for i := range s.Tags {
		e.tag(&s.Tags[i], i == len(s.Tags)-1)
	}
	e.line(1, "]")
	e.line(0, "}\n")
	if e.err == nil && e.b.Len() > MaxFile {
		e.fail(ErrLimit, "a file of %d octets", e.b.Len())
	}
	return e.b.Bytes(), e.err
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
	for i := range s.Tags {
		if len(s.Tags[i].Name) > maxName {
			e.fail(ErrFormat, "a tag with a name of %d characters", len(s.Tags[i].Name))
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
			if !isName(m.Name) || seen[fold(m.Name)] || m.Elements < 0 {
				e.fail(ErrFormat, "the member %q of %q", m.Name, t.Name)
			}
			seen[fold(m.Name)] = true
			if !single(m.Type) && e.types[fold(m.Type)] == nil {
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
			e.b.WriteString(`, "elements": ` + strconv.Itoa(m.Elements))
		}
		e.b.WriteString("}" + comma(i == len(t.Members)-1))
	}
	if len(t.Members) > 0 {
		e.line(2)
	}
	e.b.WriteString("]}" + comma(last))
}

func (e *encoder) tag(t *Tag, last bool) {
	e.line(2, "{")
	e.line(3, `"name": `, e.quote(t.Name), ",")
	if t.Type != "" {
		e.line(3, `"type": `, e.quote(t.Type), ",")
		if !single(t.Type) && e.types[fold(t.Type)] == nil {
			e.fail(ErrFormat, "the type %q of %q is not there", t.Type, t.Name)
		}
	} else if t.Value.Unreadable == nil || t.Dims != nil {
		e.fail(ErrFormat, "%q has no type", t.Name)
	}
	if t.Dims != nil {
		if len(t.Dims) == 0 || len(t.Dims) > 3 || slices.Min(t.Dims) < 1 {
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
		if !slices.Contains(projectOutcomes, p.Outcome) || !slices.IsSorted(p.Codes) {
			e.fail(ErrFormat, "the outcome of the project for %q", t.Name)
		}
		codes := make([]string, len(p.Codes))
		for i, c := range p.Codes {
			codes[i] = e.quote(c)
		}
		e.line(3, `"project": {"outcome": `, e.quote(p.Outcome), `, "codes": [`, strings.Join(codes, ", "), `]},`)
	}
	e.b.WriteString("\n      \"value\": ")
	if e.err == nil {
		e.value(&where{name: t.Name}, t.Type, elements(t.Dims), &t.Value, 3)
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
		e.unreadable(at, v)
	case n > 0:
		if len(v.Parts) != n || v.Text != "" {
			e.fail(ErrFormat, "%s has %d elements of %d", at, len(v.Parts), n)
			return
		}
		e.b.WriteString("[")
		for i := range v.Parts {
			if !single(typ) {
				e.line(depth + 1)
			}
			e.value(at, typ, 0, &v.Parts[i], depth+1)
			if i < n-1 {
				e.b.WriteString(comma(false))
				if single(typ) {
					e.b.WriteString(" ")
				}
			}
		}
		if !single(typ) {
			e.line(depth)
		}
		e.b.WriteString("]")
	case single(typ):
		switch {
		case v.Parts != nil || !validText(typ, v.Text):
			e.fail(ErrFormat, "%s has the value %q for %s", at, v.Text, typ)
		case bare(typ):
			e.b.WriteString(v.Text)
		default:
			e.b.WriteString(e.quote(v.Text))
		}
	case t == nil || v.Parts == nil || len(v.Parts) != len(t.Members) || v.Text != "":
		e.fail(ErrFormat, "%s does not have the members of %s", at, typ)
	default:
		e.b.WriteString("{")
		for i, m := range t.Members {
			e.line(depth+1, e.quote(m.Name), ": ")
			e.value(&where{up: at, name: m.Name}, m.Type, m.Elements, &v.Parts[i], depth+1)
			e.b.WriteString(comma(i == len(t.Members)-1))
		}
		if len(t.Members) > 0 {
			e.line(depth)
		}
		e.b.WriteString("}")
	}
}

func (e *encoder) unreadable(at *where, v *Value) {
	u := v.Unreadable
	refused := u.Code == CodeRefused
	if !slices.Contains(unreadableCodes, u.Code) || v.Parts != nil || v.Text != "" || refused != (u.Status != 0) || !refused && u.Extended != 0 {
		e.fail(ErrFormat, "%s is unreadable for %+v", at, *u)
	}
	e.b.WriteString(`{"$unreadable": ` + e.quote(u.Code))
	if refused {
		fmt.Fprintf(&e.b, `, "status": "0x%02X"`, u.Status)
	}
	if u.Extended != 0 {
		fmt.Fprintf(&e.b, `, "extended": "0x%04X"`, u.Extended)
	}
	e.b.WriteString("}")
}
