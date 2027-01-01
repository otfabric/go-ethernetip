// SPDX-License-Identifier: MIT

package cip_test

import (
	"bytes"
	"errors"
	"reflect"
	"testing"
	"unicode/utf8"

	"github.com/otfabric/go-ethernetip/cip"
)

func FuzzDecodeForwardClose(f *testing.F) {
	for _, p := range []cip.Path{cip.MessageRouterPath(), {cip.ClassSegment(4), cip.InstanceSegment(151), cip.ConnectionPointSegment(150), cip.ConnectionPointSegment(100)}, nil} {
		b, err := cip.ForwardClose{Triad: cip.Triad{Serial: 1, VendorID: 2, OriginatorSerial: 3}, Path: p}.Encode()
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	// The largest path, 255 words, with a symbol in the short form (0x61): the
	// encoder writes the ANSI extended form, which is 2 octets longer.
	f.Add(append([]byte{5, 1, 1, 0, 2, 0, 3, 0, 0, 0, 255, 0, 0x61, 'A'}, bytes.Repeat([]byte{0x24, 1}, 254)...))
	f.Fuzz(func(t *testing.T, b []byte) {
		v, err := cip.DecodeForwardClose(b)
		if err != nil {
			return
		}
		enc, err := v.Encode()
		if p, perr := v.Path.Encode(); errors.Is(err, cip.ErrTooLarge) && perr == nil && len(p) > 2*255 {
			return
		}
		if err != nil {
			t.Fatalf("%+v does not encode: %v", v, err)
		}
		w, err := cip.DecodeForwardClose(enc)
		if err != nil || !reflect.DeepEqual(v, w) {
			t.Fatalf("%+v became %+v, %v", v, w, err)
		}
	})
}

// The text forms of a path and a route: what they give encodes, decodes to
// the same and, for a path, has a text that parses.
func FuzzParsePath(f *testing.F) {
	for _, s := range []string{"@4/100/3", "@0x04/0x64", "@1", "20 04 24 64 30 03", "2004", "1/0", "1/0,2/192.168.1.10", "0x12/7", "01/010", "1/0b1", "@4/0100", "@/", ",", "1/"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for name, parse := range map[string]func(string) (cip.Path, error){"path": cip.ParsePath, "route": cip.ParseRoute} {
			p, err := parse(s)
			if err != nil {
				continue
			}
			b, err := p.Encode()
			if err != nil {
				continue // a link or a symbol that is too long
			}
			q, err := cip.DecodePath(b)
			if err != nil {
				t.Fatalf("%s %q: % X does not decode: %v", name, s, b, err)
			}
			if c, err := q.Encode(); err != nil || string(b) != string(c) {
				t.Fatalf("%s %q: % X became % X, %v", name, s, b, c, err)
			}
		}
	})
}

// The connection parameters of both widths and a STRING2.
func FuzzDecodeFields(f *testing.F) {
	f.Add(uint32(0x43F8), []byte{2, 0, 'a', 0, 0xAC, 0x20})
	f.Add(uint32(0x42000100), []byte{1, 0, 0x00, 0xD8})
	f.Add(uint32(0xFFFFFFFF), []byte{0xFF, 0xFF})
	f.Fuzz(func(t *testing.T, v uint32, b []byte) {
		if p := cip.DecodeNetworkParams16(uint16(v)); true {
			got, err := p.Encode16()
			if want := uint16(v) &^ (1 << 12); err != nil || got != want {
				t.Fatalf("0x%04X became 0x%04X, %v", want, got, err)
			}
		}
		if p := cip.DecodeNetworkParams32(v); true {
			got, err := p.Encode32()
			// Bit 28 and the bits between the flag and the size are reserved.
			if want := v & 0xEE00FFFF; err != nil || got != want {
				t.Fatalf("0x%08X became 0x%08X, %v", want, got, err)
			}
		}
		r := cip.NewReader(b)
		if s := r.String2(); r.Err() == nil && !utf8.ValidString(s) {
			t.Fatalf("% X: %q", b, s)
		}
	})
}
