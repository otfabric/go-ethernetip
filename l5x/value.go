// SPDX-License-Identifier: MIT

package l5x

import (
	"encoding/xml"
	"errors"
	"math"
	"strconv"
	"strings"
)

// State says whether a value is known.
type State uint8

// States of a value.
const (
	// NotGiven: the file has no value.
	NotGiven State = iota
	// Given: the value is known, with everything in it.
	Given
	// Partial: a structure or an array of which something is known and
	// something is not. It does not initialise the whole.
	Partial
	// NotUnderstood: the file has a value in a form that is not read, or one
	// that does not fit its declaration.
	NotUnderstood
)

// String returns the name of the state.
func (s State) String() string {
	switch s {
	case NotGiven:
		return "not given"
	case Given:
		return "given"
	case Partial:
		return "partial"
	default:
		return "not understood"
	}
}

// Kind is what a [Value] holds.
type Kind uint8

// Kinds of values.
const (
	// KindNone: nothing, because the state is NotGiven or NotUnderstood.
	KindNone Kind = iota
	KindBool
	KindInt
	KindUint
	KindReal
	KindString
	KindArray
	KindStructure
)

// Value is a value in an export. Look at State first: only a value that is
// [Given] is known as a whole, and no other one is a zero.
type Value struct {
	State State
	Kind  Kind
	// Type is the data type, and Dims are the dimensions of an array.
	Type string
	Dims []int
	// Text is a single value as written in the file, or the octets of a
	// string.
	Text string
	// Reason says why a value is not Given.
	Reason string
	// Items are the elements of an array, in the order of their index, or
	// the members of a structure. What the file leaves out is not among them.
	Items []Item

	signed  int64  // of a KindInt
	bits    uint64 // of a KindBool or KindUint, or of the float64 of a KindReal
	length  string // of a string, as written
	present bool   // the value of a tag for which the file has any form
	quoted  bool   // the text was the content of the element
}

// Item is an element of an array or a member of a structure.
type Item struct {
	// Name is the name of a member.
	Name string
	// Index is the place of an element, counted from 0 over all dimensions,
	// the last one fastest.
	Index int
	Value Value
}

// Bool returns the value of a BOOL.
func (v *Value) Bool() (value, ok bool) { return v.bits != 0, v.State == Given && v.Kind == KindBool }

// Int returns the value of a signed integer.
func (v *Value) Int() (int64, bool) {
	return v.signed, v.State == Given && v.Kind == KindInt
}

// Uint returns the value of an unsigned integer.
func (v *Value) Uint() (uint64, bool) { return v.bits, v.State == Given && v.Kind == KindUint }

// Real returns the value of a REAL or LREAL. A REAL is exact.
func (v *Value) Real() (float64, bool) {
	return math.Float64frombits(v.bits), v.State == Given && v.Kind == KindReal
}

// Str returns the octets of a string.
func (v *Value) Str() (string, bool) { return v.Text, v.State == Given && v.Kind == KindString }

// Member returns the member of a structure called name, without regard to
// case.
func (v *Value) Member(name string) (*Value, bool) {
	if v.Kind == KindStructure {
		for i := range v.Items {
			if strings.EqualFold(v.Items[i].Name, name) {
				return &v.Items[i].Value, true
			}
		}
	}
	return nil, false
}

// refuse makes the value one that was not understood. Nothing of it is left
// to be used by mistake but its text.
func (v *Value) refuse(reason string) {
	reason = message("%s", reason)
	v.State, v.Kind, v.Reason, v.Items = NotUnderstood, KindNone, reason, nil
}

// Raw forms of a value, as the attribute Format names them. Raw is the name
// this package gives a form without that attribute.
const (
	formRaw       = "Raw"
	formL5K       = "L5K"
	formDecorated = "Decorated"
	formString    = "String"
)

// valueReader collects the elements Data of a tag. An export can have the
// same value in several forms, in the order raw, L5K, decorated; what comes
// later replaces what came before (1756-RM014). Only the last of these is
// read, and the form String that string tags have in its place.
type valueReader struct {
	value Value
	read  bool
	forms []string
	fault string
}

func (v *valueReader) result() Value {
	switch {
	case len(v.forms) == 0:
		return Value{}
	case v.fault != "":
		v.value.refuse(v.fault)
	case !v.read:
		v.value.refuse("only in the form " + strings.Join(v.forms, ", "))
	}
	v.value.present = true
	return v.value
}

func (d *reader) data(el xml.StartElement, v *valueReader) error {
	form, err := d.kept(el, "Format", "")
	if err != nil {
		return err
	}
	if form == "" {
		form = formRaw
	}
	if len(v.forms) < 8 {
		v.forms = append(v.forms, form)
	}
	if v.read {
		v.fault = "the form " + form + " after the form that is read"
		return d.discard()
	}
	switch form {
	case formDecorated:
		v.read = true
		return d.decorated(v)
	case formString:
		v.read = true
		return d.stringForm(el, &v.value)
	default:
		return d.discard()
	}
}

func (d *reader) decorated(v *valueReader) error {
	n := 0
	err := d.children(nil, func(el xml.StartElement) error {
		n++
		switch name(el) {
		case "DataValue", "Array", "Structure":
			return d.node(el, &v.value)
		default:
			v.fault = "an element that is not known"
			return d.skip(el)
		}
	})
	if n != 1 {
		v.fault = "not one value in the decorated form"
	}
	return err
}

func (d *reader) stringForm(el xml.StartElement, v *Value) error {
	if err := d.countValue(); err != nil {
		return err
	}
	v.Kind, v.quoted, v.length = KindString, true, attr(el, "Length")
	return d.content(v)
}

func (d *reader) countValue() error {
	return d.count(&d.values, 1, d.lim.Values, "values")
}

// content reads the text of an element as the text of a value.
func (d *reader) content(v *Value) error {
	var b strings.Builder
	err := d.children(&b, d.skip)
	v.Text = strings.TrimSpace(b.String())
	return err
}

// node reads a value of the decorated form as it is written. Whether it fits
// the declaration is seen when the whole file is known ([Project.settle]).
func (d *reader) node(el xml.StartElement, v *Value) error {
	if err := d.countValue(); err != nil {
		return err
	}
	d.forces(el)
	var err error
	if v.Type, err = d.kept(el, "DataType", ""); err != nil {
		return err
	}
	switch name(el) {
	case "Array", "ArrayMember":
		return d.array(el, v)
	case "Structure", "StructureMember":
		return d.structure(v)
	default:
		return d.single(el, v)
	}
}

// forces counts the attributes about forces. They are no values.
func (d *reader) forces(el xml.StartElement) {
	for _, a := range el.Attr {
		if strings.HasPrefix(a.Name.Local, "Force") {
			d.skipName("@" + a.Name.Local)
		}
	}
}

func (d *reader) single(el xml.StartElement, v *Value) error {
	s, ok := lookupAttr(el, "Value")
	if !ok {
		v.quoted = true
		return d.content(v)
	}
	v.Text = s
	if err := d.count(&d.text, len(s), d.lim.Text, "octets of text"); err != nil {
		return err
	}
	return d.children(nil, d.skip)
}

func (d *reader) array(el xml.StartElement, v *Value) error {
	v.Kind = KindArray
	fault := ""
	var ok bool
	if v.Dims, ok = dimensions(attr(el, "Dimensions"), ","); !ok {
		fault = "an array without valid dimensions"
	}
	last := -1
	err := d.children(nil, func(el xml.StartElement) error {
		if name(el) != "Element" {
			fault = "an element that is not known"
			return d.skip(el)
		}
		it := Item{Value: Value{Type: v.Type}}
		if err := d.element(el, &it.Value); err != nil {
			return err
		}
		if fault != "" {
			return nil
		}
		if it.Index, ok = index(attr(el, "Index"), v.Dims); !ok || it.Index <= last {
			fault = "an array element with an index that is wrong, given twice or out of order"
			return nil
		}
		last = it.Index
		v.Items = append(v.Items, it)
		return nil
	})
	if fault != "" {
		v.refuse(fault)
	}
	return err
}

// element reads an element of an array: a value, or a structure in it.
func (d *reader) element(el xml.StartElement, v *Value) error {
	if _, ok := lookupAttr(el, "Value"); ok {
		if err := d.countValue(); err != nil {
			return err
		}
		d.forces(el)
		return d.single(el, v)
	}
	n := 0
	err := d.children(nil, func(el xml.StartElement) error {
		if name(el) != "Structure" {
			return d.skip(el)
		}
		n++
		*v = Value{}
		return d.node(el, v)
	})
	if n != 1 {
		v.refuse("an array element without one value")
	}
	return err
}

func (d *reader) structure(v *Value) error {
	v.Kind = KindStructure
	fault := ""
	names := map[string]bool{}
	err := d.children(nil, func(el xml.StartElement) error {
		switch name(el) {
		case "DataValueMember", "ArrayMember", "StructureMember":
		default:
			fault = "an element that is not known"
			return d.skip(el)
		}
		var it Item
		var err error
		if it.Name, err = d.kept(el, "Name", ""); err != nil {
			return err
		}
		if names[fold(it.Name)] {
			fault = "a member that is given twice"
		}
		names[fold(it.Name)] = true
		if err := d.node(el, &it.Value); err != nil {
			return err
		}
		v.Items = append(v.Items, it)
		return nil
	})
	if fault != "" {
		v.refuse(fault)
		return err
	}
	// A string is a structure whose DATA is written as one text.
	if it := v.Items; len(it) == 2 && it[0].Name == "LEN" && it[1].Name == "DATA" && it[1].Value.quoted {
		v.Kind, v.quoted, v.Items = KindString, true, nil
		v.Text, v.length = it[1].Value.Text, it[0].Value.Text
	}
	return err
}

// indexes returns the numbers of "[1,2]", an element of an array of these
// dimensions.
func indexes(s string, dims []int) ([]int, bool) {
	if len(s) < 3 || s[0] != '[' || s[len(s)-1] != ']' {
		return nil, false
	}
	parts := strings.Split(s[1:len(s)-1], ",")
	if len(parts) != len(dims) {
		return nil, false
	}
	at := make([]int, len(dims))
	for i, f := range parts {
		n, err := strconv.ParseUint(f, 10, 31)
		if err != nil || int(n) >= dims[i] {
			return nil, false
		}
		at[i] = int(n)
	}
	return at, true
}

// index returns the place of an element, the last dimension fastest.
func index(s string, dims []int) (int, bool) {
	at, ok := indexes(s, dims)
	place := 0
	for i, n := range at {
		place = place*dims[i] + n
	}
	return place, ok
}

func product(dims []int) int {
	n := 1
	for _, d := range dims {
		n *= d // within maxElements, see dimensions
	}
	return n
}

// atomic is a type with a single value; bits is 0 for a type whose values
// are not read (dates and times).
type atomic struct {
	kind Kind
	bits int
}

var atomics = map[string]atomic{
	"BOOL": {KindBool, 1}, "BIT": {KindBool, 1},
	"SINT": {KindInt, 8}, "INT": {KindInt, 16}, "DINT": {KindInt, 32}, "LINT": {KindInt, 64},
	"USINT": {KindUint, 8}, "UINT": {KindUint, 16}, "UDINT": {KindUint, 32}, "ULINT": {KindUint, 64},
	"REAL": {KindReal, 32}, "LREAL": {KindReal, 64},
	"TIME": {}, "TIME32": {}, "LTIME": {}, "DT": {}, "LDT": {},
}

// stringLength is the number of characters of the predefined STRING.
const stringLength = 82

const (
	reasonRange = "a number outside the range of its type"
	reasonForm  = "a value in a form that is not read"
)

// settler compares values with the declarations. contradiction says that
// something did not fit, rather than being absent or in another form.
type settler struct {
	p             *Project
	contradiction bool
}

func (s *settler) contradicts(v *Value, reason string) {
	s.contradiction = true
	v.refuse(reason)
}

// settle gives v and all values in it their state, for a declaration of the
// type typ with the dimensions dims.
func (s *settler) settle(v *Value, typ string, dims []int) {
	switch {
	case v.State == NotUnderstood:
	case !sameType(v.Type, typ):
		s.contradicts(v, "a value of another data type than declared")
	case dims != nil:
		s.array(v, typ, dims)
	case v.Kind == KindArray:
		s.contradicts(v, "an array for a single value")
	default:
		s.one(v, typ)
	}
}

func sameType(value, declared string) bool {
	return strings.EqualFold(value, declared) ||
		strings.EqualFold(value, "BOOL") && strings.EqualFold(declared, "BIT")
}

func (s *settler) array(v *Value, typ string, dims []int) {
	if v.Kind != KindArray || len(v.Dims) != len(dims) {
		s.contradicts(v, "other dimensions than declared")
		return
	}
	for i := range dims {
		if v.Dims[i] != dims[i] {
			s.contradicts(v, "other dimensions than declared")
			return
		}
	}
	for i := range v.Items {
		s.settle(&v.Items[i].Value, typ, nil)
	}
	reason := ""
	if len(v.Items) < product(dims) {
		reason = strconv.Itoa(len(v.Items)) + " of " + strconv.Itoa(product(dims)) + " elements are given"
	}
	v.sum(reason)
}

// one settles a value that is no array.
func (s *settler) one(v *Value, typ string) {
	switch s.p.TypeKind(typ) {
	case TypeAtomic:
		a := atomics[strings.ToUpper(typ)]
		switch {
		case v.Kind != KindNone || v.quoted:
			s.contradicts(v, "not the single value that its type has")
		case a.bits == 0:
			v.refuse("values of this data type are not read")
		default:
			if reason := v.number(a); reason != "" {
				s.contradiction = s.contradiction || reason == reasonRange
				v.refuse(reason)
			}
		}
	case TypeString:
		s.text(v, typ)
	case TypeUser:
		t, _ := s.p.Type(typ)
		s.members(v, t)
	default:
		if v.Kind != KindStructure {
			v.refuse("a value of a data type that the file does not describe")
			return
		}
		for i := range v.Items {
			it := &v.Items[i].Value
			s.settle(it, it.Type, it.Dims)
		}
		v.sum("the file does not describe the data type, so members may be missing")
	}
}

// members settles a structure of a user-defined type.
func (s *settler) members(v *Value, t *DataType) {
	if v.Kind != KindStructure {
		s.contradicts(v, "not the structure that its type is")
		return
	}
	given := map[string]bool{}
	for i := range v.Items {
		it := &v.Items[i]
		m, ok := t.Member(it.Name)
		if !ok || m.Hidden {
			s.contradicts(v, "a member that its type does not have")
			return
		}
		given[fold(it.Name)] = true
		s.settle(&it.Value, m.Type, m.dims())
	}
	reason := ""
	for i := range t.Members {
		if m := &t.Members[i]; !m.Hidden && !given[fold(m.Name)] {
			reason = "the member " + m.Name + " is not given"
			break
		}
	}
	v.sum(reason)
}

// sum gives a structure or an array its state from those of its items.
// missing says what the items do not have.
func (v *Value) sum(missing string) {
	known, open := 0, missing
	for i := range v.Items {
		it := &v.Items[i]
		if it.Value.State == Given {
			known++
			continue
		}
		if it.Value.State == Partial {
			known++
		}
		if open == "" {
			where := it.Name
			if v.Kind == KindArray {
				where = "element " + strconv.Itoa(it.Index)
			}
			open = where + ": " + it.Value.Reason
		}
	}
	switch {
	case open == "":
		v.State = Given
	case known > 0:
		v.State, v.Reason = Partial, open
	default:
		v.refuse(open)
	}
}

// text settles a string.
func (s *settler) text(v *Value, typ string) {
	if v.Kind != KindString {
		s.contradicts(v, "not the string that its type is")
		return
	}
	capacity := stringLength
	if t, ok := s.p.Type(typ); ok {
		capacity = 0
		if m, ok := t.Member("DATA"); ok {
			capacity = m.Dimension
		}
	}
	b, ok := unquote(v.Text)
	if v.Text == "" {
		b, ok = "", true // seen for a string of length 0
	}
	if !ok {
		v.refuse(reasonForm)
		return
	}
	if n, err := strconv.Atoi(v.length); err != nil || n != len(b) || n > capacity {
		s.contradicts(v, "a string whose length is not that of its text, or above that of its type")
		return
	}
	v.Text, v.State = b, Given
}

// unquote returns the octets of 'text'. The escapes are those seen in
// exports: $$, $', $t, $l, $p, $r and $hh.
func unquote(s string) (string, bool) {
	if len(s) < 2 || s[0] != '\'' || s[len(s)-1] != '\'' {
		return "", false
	}
	s = s[1 : len(s)-1]
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c < ' ' || c > '~' || c == '\'':
			return "", false
		case c != '$':
			b = append(b, c)
			continue
		case i+1 == len(s):
			return "", false
		}
		i++
		switch s[i] {
		case '$', '\'':
			b = append(b, s[i])
		case 't', 'T':
			b = append(b, '\t')
		case 'l', 'L':
			b = append(b, '\n')
		case 'p', 'P':
			b = append(b, '\f')
		case 'r', 'R':
			b = append(b, '\r')
		default:
			if i+2 > len(s) {
				return "", false
			}
			n, err := strconv.ParseUint(s[i:min(i+2, len(s))], 16, 8)
			if err != nil || i+1 == len(s) {
				return "", false
			}
			b = append(b, byte(n))
			i++
		}
	}
	return string(b), true
}

// number reads the text as a value of the type a, or says why it is none.
func (v *Value) number(a atomic) (reason string) {
	if a.kind == KindReal {
		return v.real(a)
	}
	bits, err := pattern(v.Text, a.bits)
	n := signed(bits, a.bits)
	if a.kind == KindInt && !strings.ContainsAny(v.Text, "#'") { // decimal
		n, err = strconv.ParseInt(v.Text, 10, a.bits)
	}
	switch {
	case errors.Is(err, strconv.ErrRange):
		return reasonRange
	case err != nil:
		return reasonForm
	case a.kind == KindInt:
		v.signed = n
	default:
		v.bits = bits
	}
	v.State, v.Kind = Given, a.kind
	return ""
}

var bases = []struct {
	prefix string
	base   int
}{{"2#", 2}, {"8#", 8}, {"16#", 16}}

// pattern reads an unsigned number in decimal, or the bits of a value in
// another base or as characters, the first character the most significant.
func pattern(s string, size int) (uint64, error) {
	for _, b := range bases {
		if digits, ok := strings.CutPrefix(s, b.prefix); ok {
			return strconv.ParseUint(strings.ReplaceAll(digits, "_", ""), b.base, size)
		}
	}
	if strings.HasPrefix(s, "'") {
		b, ok := unquote(s)
		if !ok || len(b)*8 != size {
			return 0, strconv.ErrSyntax
		}
		n := uint64(0)
		for i := range len(b) {
			n = n<<8 | uint64(b[i])
		}
		return n, nil
	}
	return strconv.ParseUint(s, 10, size)
}

// signed returns the two's complement number that has these bits.
func signed(n uint64, size int) int64 {
	half := uint64(1) << (size - 1)
	if n < half {
		return int64(n & math.MaxInt64)
	}
	return int64((n-half)&math.MaxInt64) - int64((half-1)&math.MaxInt64) - 1
}

func (v *Value) real(a atomic) (reason string) {
	// ParseFloat accepts more than a decimal number.
	if v.Text == "" || strings.Trim(v.Text, "0123456789+-.eE") != "" {
		return reasonForm
	}
	f, err := strconv.ParseFloat(v.Text, a.bits)
	if errors.Is(err, strconv.ErrRange) {
		return reasonRange
	} else if err != nil {
		return reasonForm
	}
	mantissa, _, _ := strings.Cut(strings.ToLower(v.Text), "e")
	if f == 0 && strings.ContainsAny(mantissa, "123456789") {
		return reasonRange // too small: not a zero in the file
	}
	v.State, v.Kind, v.bits = Given, KindReal, math.Float64bits(f)
	return ""
}
