// SPDX-License-Identifier: MIT

package cip_test

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/otfabric/go-ethernetip/cip"
)

// The first and the last value of each form of a segment: the octets, and
// the same segment from them. The values that do not fit are in
// TestEncodeSegmentErrors.
func TestSegmentRanges(t *testing.T) {
	for _, tc := range []struct {
		seg  cip.Segment
		want string // padded
	}{
		{cip.PortSegment{Port: 14, Link: []byte{0}}, "0E 00"},
		{cip.PortSegment{Port: 15, Link: []byte{0}}, "0F 0F00 00"},
		{cip.PortSegment{Port: 0xFFFF, Link: []byte{0}}, "0F FFFF 00"},
		{cip.PortSegment{Port: 14, Link: []byte{1, 2}}, "1E 02 0102"},
		{cip.PortSegment{Port: 15, Link: []byte{1, 2, 3}}, "1F 03 0F00 010203 00"},
		{cip.KeySegment{Major: 0x7F, Minor: 0xFF}, "34 04 0000 0000 0000 7F FF"},
		{cip.KeySegment{Major: 0x7F, Compatible: true}, "34 04 0000 0000 0000 FF 00"},
		{cip.NetworkSegment{Subtype: 0, Data: []byte{1}}, "40 01"},
		{cip.NetworkSegment{Subtype: 0x0F, Data: []byte{1}}, "4F 01"},
		{cip.NetworkSegment{Subtype: 0x10, Data: []byte{1, 2}}, "50 01 0102"},
		{cip.NetworkSegment{Subtype: 0x1F, Data: []byte{1, 2}}, "5F 01 0102"},
	} {
		want := unhex(t, tc.want)
		b, err := cip.Path{tc.seg}.Encode()
		if err != nil || !bytes.Equal(b, want) {
			t.Errorf("%v is % X, %v, want % X", tc.seg, b, err, want)
		}
		if p, err := cip.DecodePath(want); err != nil || !reflect.DeepEqual(p, cip.Path{tc.seg}) {
			t.Errorf("% X is %v, %v, want %v", want, p, err, tc.seg)
		}
	}
}

// A link is shown as text when every octet is a graphic character of ASCII
// or a space, and else in hex.
func TestPortLinkText(t *testing.T) {
	for _, tc := range []struct{ link, want string }{
		{" ~", "port 1: ~"}, {"\x1f~", "port 1:0x1f7e"}, {" \x7f", "port 1:0x207f"}, {"\x1b[", "port 1:0x1b5b"},
	} {
		if got := (cip.PortSegment{Port: 1, Link: []byte(tc.link)}).String(); got != tc.want {
			t.Errorf("%q is %q, want %q", tc.link, got, tc.want)
		}
	}
	for sub, want := range map[uint8]string{0: "network 0x40 01", 0x1F: "network 0x5F 01"} {
		if got := (cip.NetworkSegment{Subtype: sub, Data: []byte{1}}).String(); got != want {
			t.Errorf("subtype 0x%02X is %q, want %q", sub, got, want)
		}
	}
}
