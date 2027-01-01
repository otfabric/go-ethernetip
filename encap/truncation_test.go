// SPDX-License-Identifier: MIT

package encap_test

import (
	"errors"
	"reflect"
	"testing"

	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/encap"
)

// Every structure cut at every octet is refused: with ErrTruncated where it
// ends too early, and with ErrMalformed where the octets are not as many as
// its length field or its type says.
func TestTruncatedEverywhere(t *testing.T) {
	encoded := func(b []byte, err error) []byte {
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	items := encoded(encap.AppendCPF(nil, []encap.Item{encap.ConnectedAddress(1), {Type: encap.ItemConnectedData, Data: []byte{1, 2, 3}}}))
	identity := encap.IdentityItem{ProtocolVersion: 1, Socket: encap.Sockaddr{Family: encap.AFInet, Port: 1}, Identity: cip.Identity{ProductName: "abc"}}
	for _, tc := range []struct {
		name   string
		in     []byte
		decode func([]byte) error
		// want is the answer from a length on, where it is not ErrTruncated.
		want map[int]error
	}{
		{"header", encap.Header{}.AppendTo(nil), func(b []byte) error { _, err := encap.DecodeHeader(b); return err }, nil},
		{"packet", encoded(encap.Packet{Data: []byte{1, 2, 3}}.Encode()), func(b []byte) error { _, err := encap.Decode(b); return err }, map[int]error{encap.HeaderSize: encap.ErrMalformed}},
		{"items", items, func(b []byte) error { _, err := encap.DecodeCPF(b); return err }, nil},
		{"RR data", append(make([]byte, 6), items...), func(b []byte) error { _, err := encap.DecodeRRData(b); return err }, nil},
		{"sockaddr", encap.Sockaddr{Family: encap.AFInet}.Encode(), func(b []byte) error { _, err := encap.DecodeSockaddr(b); return err }, nil},
		{"register", encap.Register{ProtocolVersion: 1}.Encode(), func(b []byte) error { _, err := encap.DecodeRegister(b); return err }, nil},
		{"identity item", encoded(identity.Encode()), func(b []byte) error { _, err := encap.DecodeIdentityItem(b); return err }, map[int]error{18: encap.ErrMalformed, 36: nil}},
		{"service item", encoded(encap.ServiceItem{Version: 1, Name: "Communications"}.Encode()), func(b []byte) error { _, err := encap.DecodeServiceItem(b); return err }, nil},
		{"sequenced address", encap.SequencedAddress{}.Encode(), func(b []byte) error { _, err := encap.DecodeSequencedAddress(b); return err }, map[int]error{0: encap.ErrMalformed}},
		{"connected address", encap.ConnectedAddress(1).Data, func(b []byte) error {
			_, err := encap.DecodeConnectedAddress(encap.Item{Type: encap.ItemConnectedAddress, Data: b})
			return err
		}, map[int]error{0: encap.ErrMalformed}},
	} {
		if err := tc.decode(tc.in); err != nil {
			t.Errorf("%s: %v", tc.name, err)
		}
		want := encap.ErrTruncated
		for n := range tc.in {
			if other, ok := tc.want[n]; ok {
				want = other
			}
			err := tc.decode(tc.in[:n:n])
			if !errors.Is(err, want) {
				t.Errorf("%s: the first %d of %d octets: %v, want %v", tc.name, n, len(tc.in), err, want)
			}
		}
	}
}

// Octets of any content: every decoder gives a value or one of the errors of
// the package, and gives the same for the same octets in another place.
func FuzzDecodersAgree(f *testing.F) {
	for _, s := range []string{"", registerRequest, "0200 0280 0800 01000000 02000000 B100 0400 01000000", "0100 0002AF12C0A8010A0000000000000000 0100 0C00 E9FD 02 03 3000 15CD5B07 00"} {
		f.Add(unhex(f, s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		other := append([]byte{0xFF, 0xFF, 0xFF}, b...)[3:]
		for _, decode := range []func([]byte) (any, error){
			func(b []byte) (any, error) { return encap.DecodeHeader(b) },
			func(b []byte) (any, error) { return encap.Decode(b) },
			func(b []byte) (any, error) { return encap.DecodeCPF(b) },
			func(b []byte) (any, error) { return encap.DecodeRRData(b) },
			func(b []byte) (any, error) { return encap.DecodeSockaddr(b) },
			func(b []byte) (any, error) { return encap.DecodeRegister(b) },
			func(b []byte) (any, error) { return encap.DecodeIdentityItem(b) },
			func(b []byte) (any, error) { return encap.DecodeServiceItem(b) },
			func(b []byte) (any, error) { return encap.DecodeSequencedAddress(b) },
		} {
			v, err := decode(b)
			w, err2 := decode(other)
			if (err == nil) != (err2 == nil) || err == nil && !reflect.DeepEqual(v, w) {
				t.Fatalf("%+v, %v, and elsewhere %+v, %v", v, err, w, err2)
			}
			if err != nil && errors.Is(err, encap.ErrTruncated) == errors.Is(err, encap.ErrMalformed) {
				t.Fatalf("%v matches not one error of the package", err)
			}
		}
	})
}
