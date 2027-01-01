// SPDX-License-Identifier: MIT

package cip_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/otfabric/go-ethernetip/cip"
)

// What a decoder returns may alias its input, but an append to it does not
// write into what is behind it there.
func TestAppendToAResultKeepsTheInput(t *testing.T) {
	request := "0E 03 20 01 24 01 30 07 01 02"
	path := "80 01 11 22 91 03 41 42 43 00 50 01 33 44 01 05"
	for _, tc := range []struct {
		name   string
		in     string
		behind int // octets of the input behind what the decoder gets
		slices func(b []byte) [][]byte
	}{
		{"Reader.Bytes", "01 02 03 04", 0, func(b []byte) [][]byte {
			r := cip.NewReader(b)
			return [][]byte{r.Bytes(1), r.Bytes(2)}
		}},
		{"Reader.Rest", "01 02 03 04", 2, func(b []byte) [][]byte { return [][]byte{cip.NewReader(b).Rest()} }},
		{"DecodeRequest", request + "FF FF", 2, func(b []byte) [][]byte {
			r, err := cip.DecodeRequest(b)
			if err != nil || len(r.Data) != 2 {
				t.Fatalf("%+v, %v", r, err)
			}
			return [][]byte{r.Data}
		}},
		{"DecodeResponse", "8E 00 00 00 01 02 FF FF", 2, func(b []byte) [][]byte {
			r, err := cip.DecodeResponse(b)
			if err != nil || len(r.Data) != 2 {
				t.Fatalf("%+v, %v", r, err)
			}
			return [][]byte{r.Data}
		}},
		{"SplitMultiple", "0200 0600 0E00 0E03200124013001 0E03200124013007 FFFF", 2, func(b []byte) [][]byte {
			parts, err := cip.SplitMultiple(b)
			if err != nil || len(parts) != 2 {
				t.Fatalf("%x, %v", parts, err)
			}
			return parts
		}},
		{"DecodePath", path, 0, func(b []byte) (out [][]byte) {
			p, err := cip.DecodePath(b)
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range p {
				switch s := s.(type) {
				case cip.PortSegment:
					out = append(out, s.Link)
				case cip.DataSegment:
					out = append(out, s.Data)
				}
			}
			if len(out) < 2 {
				t.Fatalf("%v", p)
			}
			return out
		}},
	} {
		b := unhex(t, tc.in)
		want := bytes.Clone(b)
		for _, s := range tc.slices(b[:len(b)-tc.behind]) {
			_ = append(s, 0xEE, 0xEE)
		}
		if !bytes.Equal(b, want) {
			t.Errorf("%s: an append to the result made % X of % X", tc.name, b, want)
		}
	}
}

// The last character of the Basic Multilingual Plane fits a STRING2, and the
// next one does not.
func TestString2LastCharacter(t *testing.T) {
	b, err := cip.AppendString2(nil, "\uFFFF")
	if err != nil || !bytes.Equal(b, []byte{1, 0, 0xFF, 0xFF}) {
		t.Errorf("U+FFFF: % X, %v", b, err)
	}
	if b, err := cip.AppendString2(nil, "\U00010000"); !errors.Is(err, cip.ErrMalformed) || len(b) != 0 {
		t.Errorf("U+10000: % X, %v, want ErrMalformed", b, err)
	}
}

// The timeout multiplier has the values 0 to 7.
func TestTimeoutMultiplierRange(t *testing.T) {
	for m := range uint8(10) {
		f := cip.ForwardOpen{TimeoutMultiplier: m, Path: cip.MessageRouterPath()}
		b, err := f.Encode()
		if m > 7 {
			if !errors.Is(err, cip.ErrMalformed) {
				t.Errorf("multiplier %d: %v, want ErrMalformed", m, err)
			}
		} else if got, err2 := cip.DecodeForwardOpen(b, false); err != nil || err2 != nil || got.TimeoutMultiplier != m {
			t.Errorf("multiplier %d became %d, %v, %v", m, got.TimeoutMultiplier, err, err2)
		}
		if got, want := cip.ConnectionTimeout(time.Millisecond, m), time.Millisecond*time.Duration(4<<min(m, 7)); got != want {
			t.Errorf("multiplier %d: a timeout of %v, want %v", m, got, want)
		}
	}
}

// A transport trigger gives back each of the values it was made of.
func TestTransportTriggerParts(t *testing.T) {
	for class := range uint8(16) {
		for trigger := range cip.Trigger(8) {
			for _, server := range []bool{false, true} {
				v := cip.NewTransportTrigger(class, trigger, server)
				if v.Class() != class || v.Trigger() != trigger || v.Server() != server {
					t.Errorf("class %d, trigger %d, server %t: 0x%02X", class, trigger, server, uint8(v))
				}
			}
		}
	}
}
