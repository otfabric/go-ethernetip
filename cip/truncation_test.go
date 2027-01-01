// SPDX-License-Identifier: MIT

package cip_test

import (
	"bytes"
	"errors"
	"reflect"
	"testing"

	"github.com/otfabric/go-ethernetip/cip"
)

// whole drops the value of a decoder.
func whole[T any](dec func([]byte) (T, error)) func([]byte) error {
	return func(b []byte) error { _, err := dec(b); return err }
}

// Every message cut at every octet: a part that is not a message itself is
// refused with ErrTruncated, and nothing else is said of it.
func TestTruncatedEverywhere(t *testing.T) {
	tri := cip.Triad{Serial: 0x1234, VendorID: 0x5678, OriginatorSerial: 0x9ABCDEF0}
	path := cip.Path{cip.ClassSegment(4), cip.InstanceSegment(0x12345), cip.ConnectionPointSegment(0x200)}
	encoded := func(b []byte, err error) []byte {
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	params := cip.NetworkParams{Type: cip.ConnectionPointToPoint, Size: 100}
	open := cip.ForwardOpen{Triad: tri, OTParams: params, TOParams: params, Path: path}
	large := open
	large.Large = true
	id, err := openerIdentity().AppendAttributes(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		in     []byte
		decode func([]byte) error
		// min is the shortest part that is a message: its data ends where
		// the octets end, or what follows is optional. 0 is none.
		min int
	}{
		{"request", encoded(cip.Request{Service: 0x0E, Path: path, Data: []byte{1, 2}}.Encode()), whole(cip.DecodeRequest), 2 + 2 + 6 + 4},
		{"response", encoded(cip.Response{Service: 0x0E, Status: 1, Extended: []uint16{2, 3}, Data: []byte{4}}.Encode()), whole(cip.DecodeResponse), 4 + 2*2},
		{"Forward_Open", encoded(open.Encode()), func(b []byte) error { _, err := cip.DecodeForwardOpen(b, false); return err }, 0},
		{"Large_Forward_Open", encoded(large.Encode()), func(b []byte) error { _, err := cip.DecodeForwardOpen(b, true); return err }, 0},
		{"Forward_Open reply", encoded(cip.ForwardOpenReply{Triad: tri, AppReply: []byte{1, 2, 3, 4}}.Encode()), whole(cip.DecodeForwardOpenReply), 0},
		{"Forward_Close", encoded(cip.ForwardClose{Triad: tri, Path: path}.Encode()), whole(cip.DecodeForwardClose), 0},
		{"Forward_Close reply", encoded(cip.ForwardCloseReply{Triad: tri, AppReply: []byte{1, 2}}.Encode()), whole(cip.DecodeForwardCloseReply), 0},
		{"connection failure", cip.ConnectionFailure{Triad: tri, RemainingPathSize: 1}.Encode(), whole(cip.DecodeConnectionFailure), 8},
		{"Unconnected_Send", encoded(cip.UnconnectedSend{Request: cip.Request{Service: 0x0E, Path: path, Data: []byte{1}}, Route: cip.Path{cip.PortSegment{Port: 1, Link: []byte{0}}}}.Encode()), whole(cip.DecodeUnconnectedSend), 0},
		{"identity", id, whole(cip.DecodeIdentity), 0},
	} {
		if err := tc.decode(tc.in); err != nil {
			t.Errorf("%s: %v", tc.name, err)
		}
		for n := range tc.in {
			err := tc.decode(tc.in[:n:n])
			if tc.min != 0 && n >= tc.min {
				if err != nil {
					t.Errorf("%s: the first %d of %d octets: %v", tc.name, n, len(tc.in), err)
				}
			} else if !errors.Is(err, cip.ErrTruncated) {
				t.Errorf("%s: the first %d of %d octets: %v, want ErrTruncated", tc.name, n, len(tc.in), err)
			}
		}
	}
}

// decodeError fails when err is not one of the three errors of the package,
// or is more than one.
func decodeError(t *testing.T, err error) {
	t.Helper()
	n := 0
	for _, e := range []error{cip.ErrTruncated, cip.ErrMalformed, cip.ErrTooLarge} {
		if errors.Is(err, e) {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%v matches %d errors of the package", err, n)
	}
}

// Octets of any content: every decoder gives a value or one of the errors of
// the package, does not change its input, and gives the same for the same
// octets in another place.
func FuzzDecodersAgree(f *testing.F) {
	for _, s := range []string{"", "91", "0E 03 20 01 24 01 30 07", "8E 00 01 01 0001", "0200 0600 0E00 0E03200124013001 0E03200124013007", "0A 0E 0900 10 03 20 01 24 01 30 07 05 00 01 00 01 00"} {
		f.Add(unhex(f, s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		in := bytes.Clone(b)
		other := append(bytes.Repeat([]byte{0xFF}, 3), b...)[3:]
		for _, decode := range []func([]byte) (any, error){
			func(b []byte) (any, error) { return cip.DecodePath(b) },
			func(b []byte) (any, error) { return cip.DecodePacked(b) },
			func(b []byte) (any, error) { return cip.DecodeRequest(b) },
			func(b []byte) (any, error) { return cip.DecodeResponse(b) },
			func(b []byte) (any, error) { return cip.DecodeForwardOpen(b, false) },
			func(b []byte) (any, error) { return cip.DecodeForwardOpen(b, true) },
			func(b []byte) (any, error) { return cip.DecodeForwardOpenReply(b) },
			func(b []byte) (any, error) { return cip.DecodeForwardClose(b) },
			func(b []byte) (any, error) { return cip.DecodeForwardCloseReply(b) },
			func(b []byte) (any, error) { return cip.DecodeConnectionFailure(b) },
			func(b []byte) (any, error) { return cip.DecodeUnconnectedSend(b) },
			func(b []byte) (any, error) { return cip.DecodeIdentity(b) },
			func(b []byte) (any, error) { return cip.SplitMultiple(b) },
		} {
			v, err := decode(b)
			w, err2 := decode(other)
			if (err == nil) != (err2 == nil) || err == nil && !reflect.DeepEqual(v, w) {
				t.Fatalf("%+v, %v, and elsewhere %+v, %v", v, err, w, err2)
			}
			if err != nil {
				decodeError(t, err)
			}
		}
		// The embedded messages lie behind each other, in the octets of b.
		if parts, err := cip.SplitMultiple(b); err == nil && len(parts) > 0 {
			rest := b[len(b)-len(bytes.Join(parts, nil)):]
			for i, p := range parts {
				if len(p) == 0 {
					continue
				}
				if &p[0] != &rest[0] {
					t.Fatalf("message %d of % X is not behind the one before", i, b)
				}
				rest = rest[len(p):]
			}
		}
		if !bytes.Equal(in, b) {
			t.Fatal("a decoder changed its input")
		}
	})
}
