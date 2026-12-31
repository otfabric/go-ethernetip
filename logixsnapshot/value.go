// SPDX-License-Identifier: MIT

package logixsnapshot

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/logix"
)

// The names of the predefined string type, and of two types that have a rule
// of their own as arrays.
const (
	typeString = "STRING"
	typeBOOL   = "BOOL"
	typeDWORD  = "DWORD"
)

// atoms are the atomic types that have a form. A DWORD is one by itself, such as
// the control word of a TIMER; an array of them is one of BOOL.
var atoms = map[string]cip.DataType{
	"BOOL": cip.TypeBOOL,
	"SINT": cip.TypeSINT, "INT": cip.TypeINT, "DINT": cip.TypeDINT, "LINT": cip.TypeLINT,
	"USINT": cip.TypeUSINT, "UINT": cip.TypeUINT, "UDINT": cip.TypeUDINT, "ULINT": cip.TypeULINT,
	"REAL": cip.TypeREAL, "LREAL": cip.TypeLREAL, "DWORD": cip.TypeDWORD,
}

// atomName returns the name of an atomic type, false when it has no form.
func atomName(t cip.DataType) (string, bool) {
	for name, a := range atoms {
		if a == t {
			return name, true
		}
	}
	return "", false
}

// single reports whether a type is atomic or STRING.
func single(typ string) bool { return typ == typeString || atoms[typ] != 0 }

// taken reports whether a structure cannot have the name, because of its length
// or because it is that of a single value but for its case.
func taken(name string) bool {
	return name == "" || len(name) > maxName || single(strings.ToUpper(name))
}

// bare reports whether the text of a type stands without quotes in the file.
func bare(typ string) bool {
	switch atoms[typ] {
	case cip.TypeBOOL, cip.TypeSINT, cip.TypeINT, cip.TypeDINT, cip.TypeUSINT, cip.TypeUINT, cip.TypeUDINT, cip.TypeDWORD:
		return true
	default:
		return false
	}
}

// fold is a name as it is compared: Logix ignores case, and its names are
// ASCII.
func fold(s string) string {
	i := 0
	for ; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			break
		}
	}
	if i == len(s) {
		return s
	}
	b := []byte(s)
	for ; i < len(b); i++ {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 'a' - 'A'
		}
	}
	return string(b)
}

// atomText returns the text of the octets of one value of an atomic type,
// whose number was checked.
func atomText(t cip.DataType, b []byte) (string, error) {
	v := logix.Value{Type: t, Count: 1, Data: b}
	switch t {
	case cip.TypeBOOL:
		return strconv.FormatBool(b[0] != 0), nil
	case cip.TypeREAL:
		return realText(binary.LittleEndian.Uint32(b)), nil
	case cip.TypeLREAL:
		return lrealText(binary.LittleEndian.Uint64(b)), nil
	case cip.TypeUSINT, cip.TypeUINT, cip.TypeUDINT, cip.TypeULINT, cip.TypeDWORD:
		x, err := v.Uint(0)
		return strconv.FormatUint(x, 10), err
	default:
		x, err := v.Int(0)
		return strconv.FormatInt(x, 10), err
	}
}

// realText and lrealText give the shortest text with the same bits. The bits
// of a NaN are all written: they are data like any other.
func realText(u uint32) string {
	f := math.Float32frombits(u)
	if math.IsNaN(float64(f)) {
		return fmt.Sprintf("NaN:%08X", u)
	}
	return strconv.FormatFloat(float64(f), 'g', -1, 32)
}

func lrealText(u uint64) string {
	f := math.Float64frombits(u)
	if math.IsNaN(float64(f)) {
		return fmt.Sprintf("NaN:%016X", u)
	}
	return strconv.FormatFloat(f, 'g', -1, 64)
}

// validText reports whether text is the one form of a value of the type.
func validText(typ, text string) bool {
	switch t := atoms[typ]; {
	case typ == typeString:
		b, ok := stringOctets(text)
		return ok && stringText(b) == text
	case t == 0:
		return false
	case t == cip.TypeBOOL:
		return text == "true" || text == "false"
	case t == cip.TypeREAL:
		if bits, ok := strings.CutPrefix(text, "NaN:"); ok {
			u, err := strconv.ParseUint(bits, 16, 32)
			return err == nil && realText(uint32(u&math.MaxUint32)) == text
		}
		f, err := strconv.ParseFloat(text, 32)
		return err == nil && realText(math.Float32bits(float32(f))) == text
	case t == cip.TypeLREAL:
		if bits, ok := strings.CutPrefix(text, "NaN:"); ok {
			u, err := strconv.ParseUint(bits, 16, 64)
			return err == nil && lrealText(u) == text
		}
		f, err := strconv.ParseFloat(text, 64)
		return err == nil && lrealText(math.Float64bits(f)) == text
	case t.IsSigned():
		x, err := strconv.ParseInt(text, 10, 8*t.Size())
		return err == nil && strconv.FormatInt(x, 10) == text
	default:
		x, err := strconv.ParseUint(text, 10, 8*t.Size())
		return err == nil && strconv.FormatUint(x, 10) == text
	}
}

const digits = "0123456789ABCDEF"

// escape writes octets as text: printable ASCII as it is but for the dollar,
// and any other octet as a dollar and two hexadecimal digits.
func escape(b []byte) string {
	var s strings.Builder
	for _, c := range b {
		switch {
		case c == '$':
			s.WriteString("$$")
		case c >= 0x20 && c <= 0x7E:
			s.WriteByte(c)
		default:
			s.Write([]byte{'$', digits[c>>4], digits[c&0xF]})
		}
	}
	return s.String()
}

// unescape is the reverse of escape, up to the first "$[", which it returns
// with what follows.
func unescape(s string) (b []byte, rest string, ok bool) {
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] != '$':
			b = append(b, s[i])
			continue
		case strings.HasPrefix(s[i:], "$["):
			return b, s[i:], true
		case strings.HasPrefix(s[i:], "$$"):
			b = append(b, '$')
			i++
			continue
		case len(s) < i+3:
			return nil, "", false
		}
		x, err := strconv.ParseUint(s[i+1:i+3], 16, 8)
		if err != nil {
			return nil, "", false
		}
		b, i = append(b, uint8(x&0xFF)), i+2
	}
	return b, "", true
}

// stringText returns the text of a STRING of 88 octets: its length, its 82
// characters and 2 octets of padding, which are left out.
func stringText(b []byte) string {
	data := b[4 : 4+logix.StringCapacity]
	n := binary.LittleEndian.Uint32(b)
	if n > logix.StringCapacity {
		x, _ := logix.Value{Type: cip.TypeDINT, Count: 1, Data: b[:4]}.Int(0)
		return fmt.Sprintf("$[%d:%X]", x, trimmed(data))
	}
	s := escape(data[:n])
	if rest := trimmed(data[n:]); len(rest) > 0 {
		s += fmt.Sprintf("$[%X]", rest)
	}
	return s
}

// trimmed leaves out the zeros at the end.
func trimmed(b []byte) []byte {
	for len(b) > 0 && b[len(b)-1] == 0 {
		b = b[:len(b)-1]
	}
	return b
}

// stringOctets is the reverse of stringText.
func stringOctets(text string) ([]byte, bool) {
	s, rest, ok := unescape(text)
	if !ok || len(s) > logix.StringCapacity {
		return nil, false
	}
	b := make([]byte, logix.StringSize)
	n := uint32(len(s) & 0x7F)
	if rest != "" {
		in, closed := strings.CutSuffix(strings.TrimPrefix(rest, "$["), "]")
		if !closed {
			return nil, false
		}
		if length, octets, wrong := strings.Cut(in, ":"); wrong {
			x, err := strconv.ParseInt(length, 10, 32)
			if err != nil || len(s) > 0 {
				return nil, false
			}
			n, in = uint32(x&math.MaxUint32), octets
		}
		more, err := hex.DecodeString(in)
		if err != nil || len(s)+len(more) > logix.StringCapacity {
			return nil, false
		}
		s = append(s, more...)
	}
	binary.LittleEndian.PutUint32(b, n)
	copy(b[4:], s)
	return b, true
}
