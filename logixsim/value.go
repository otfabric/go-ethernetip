// SPDX-License-Identifier: MIT

package logixsim

import (
	"encoding/binary"
	"fmt"
	"math"
	"strings"

	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/l5x"
	"github.com/otfabric/go-ethernetip/logix"
)

// encoder writes what a project says of a value into the octets of a tag, and
// leaves the rest alone.
type encoder struct {
	l      *layouter
	code   cip.DataType // of an atomic type
	layout *Layout      // of a structure
	dims   []int
	data   []byte
	fault  string // the first thing that did not fit
}

func (e *encoder) fail(why string) {
	if e.fault == "" {
		e.fault = why
	}
}

func (e *encoder) tag(v *l5x.Value) {
	if len(e.dims) == 0 {
		e.one(v, 0, e.code, e.layout)
		return
	}
	e.array(v, 0, e.code, e.layout)
}

func (e *encoder) array(v *l5x.Value, at int, code cip.DataType, layout *Layout) {
	if v.State != l5x.Given && v.State != l5x.Partial {
		return
	}
	if v.Kind != l5x.KindArray {
		e.fail("no array where one is declared")
		return
	}
	for i := range v.Items {
		x := &v.Items[i]
		switch {
		case layout != nil:
			e.one(&x.Value, at+x.Index*int(layout.Template.Size), 0, layout)
		case code == cip.TypeBOOL:
			e.bit(&x.Value, at+x.Index/8, x.Index%8)
		default:
			e.one(&x.Value, at+x.Index*code.Size(), code, nil)
		}
	}
}

// one writes a single value: a structure with a layout, or an atomic one.
func (e *encoder) one(v *l5x.Value, at int, code cip.DataType, layout *Layout) {
	switch {
	case v.State != l5x.Given && v.State != l5x.Partial:
		return
	case layout == nil:
		e.atomic(v, at, code)
	case v.Kind == l5x.KindString:
		e.text(v, at, &layout.Template)
	case v.Kind == l5x.KindStructure:
		for i := range v.Items {
			e.member(&v.Items[i], at, &layout.Template)
		}
	default:
		e.fail("no structure where one is declared")
	}
}

func (e *encoder) member(x *l5x.Item, at int, t *logix.Template) {
	m := e.l.member(t, x.Name)
	if m == nil {
		e.fail(fmt.Sprintf("%s has no member %s", t.Name, x.Name))
		return
	}
	at += int(m.Offset)
	switch {
	case m.Type.IsStruct():
		e.one(&x.Value, at, 0, e.l.byID[m.Type.Template()])
	case m.Type.Atomic() == cip.TypeBOOL:
		e.bit(&x.Value, at+int(m.Info/8), int(m.Info%8))
	case m.Type.Atomic() == cip.TypeDWORD && m.Type.Dims() == 1:
		e.array(&x.Value, at, cip.TypeBOOL, nil)
	case m.Type.Dims() == 1:
		e.array(&x.Value, at, m.Type.Atomic(), nil)
	default:
		e.one(&x.Value, at, m.Type.Atomic(), nil)
	}
}

func (e *encoder) bit(v *l5x.Value, at, bit int) {
	if v.State != l5x.Given {
		return
	}
	on, ok := v.Bool()
	switch {
	case !ok:
		e.fail("no BOOL where one is declared")
	case on:
		e.data[at] |= 1 << bit
	}
}

func (e *encoder) atomic(v *l5x.Value, at int, code cip.DataType) {
	if v.State != l5x.Given {
		return
	}
	var bits uint64
	ok := false
	switch code {
	case cip.TypeBOOL:
		var on bool
		if on, ok = v.Bool(); on {
			bits = 1
		}
	case cip.TypeUSINT, cip.TypeUINT, cip.TypeUDINT, cip.TypeULINT:
		bits, ok = v.Uint()
	case cip.TypeREAL, cip.TypeLREAL:
		var f float64
		f, ok = v.Real()
		if bits = math.Float64bits(f); code == cip.TypeREAL {
			bits = uint64(math.Float32bits(float32(f)))
		}
	default: // SINT, INT, DINT and LINT
		var n int64
		n, ok = v.Int()
		bits = uint64(n)
	}
	// The project has the range of the types it describes checked, and not
	// that of a member of a predefined one.
	if !ok || !strings.EqualFold(v.Type, code.String()) {
		e.fail(fmt.Sprintf("a value of the type %s where a %s is", v.Type, code))
		return
	}
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], bits)
	copy(e.data[at:at+code.Size()], b[:])
}

// text writes a string: its length into LEN, its octets into DATA.
func (e *encoder) text(v *l5x.Value, at int, t *logix.Template) {
	s, _ := v.Str()
	length, data := e.l.member(t, "LEN"), e.l.member(t, "DATA")
	if length == nil || data == nil || length.Type.Atomic() != cip.TypeDINT || len(s) > int(data.Info) {
		e.fail(fmt.Sprintf("%d characters do not fit in %s", len(s), t.Name))
		return
	}
	binary.LittleEndian.PutUint32(e.data[at+int(length.Offset):], uint32(len(s)))
	copy(e.data[at+int(data.Offset):], s)
}
