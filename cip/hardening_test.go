// SPDX-License-Identifier: MIT

package cip

import (
	"bytes"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/otfabric/go-ethernetip/internal/number"
)

// A number that an earlier version or another reader takes for another one is
// refused: it must not send a request to another object or device. A link is
// not taken for text either.
func TestAmbiguousNumbers(t *testing.T) {
	ambiguous := []string{"010", "0100", "01", "00", "08", "0377", "0400", "0b1", "0B1", "0o7", "1_0", "0_1", "0x_1", "0x1_0"}
	for _, n := range ambiguous {
		for _, s := range []string{"@" + n, "@" + n + "/1", "@4/" + n, "@4/ " + n, "@4/1/" + n} {
			if p, err := ParsePath(s); !errors.Is(err, ErrMalformed) || !errors.Is(err, number.ErrAmbiguous) {
				t.Errorf("ParsePath(%s) = %v, %v", s, p, err)
			}
		}
		for _, s := range []string{n + "/0", "1/" + n, "1/0," + n + "/1", "1/0,2/" + n} {
			if p, err := ParseRoute(s); !errors.Is(err, ErrMalformed) || !errors.Is(err, number.ErrAmbiguous) {
				t.Errorf("ParseRoute(%s) = %v, %v", s, p, err)
			}
		}
	}
	// What is not ambiguous is read as before.
	p, err := ParsePath("@0x04/0x0064/0")
	want := Path{ClassSegment(4), LogicalSegment{Type: LogicalInstance, Value: 100}, LogicalSegment{Type: LogicalAttribute}}
	if err != nil || !reflect.DeepEqual(p, want) {
		t.Errorf("ParsePath = %v, %v", p, err)
	}
	for link, want := range map[string][]byte{"0": {0}, "10": {10}, "0x0A": {10}, "300": []byte("300"), "10.0.0.010": []byte("10.0.0.010"), "node_1": []byte("node_1")} {
		if r, err := ParseRoute("1/" + link); err != nil || !reflect.DeepEqual(r, Path{PortSegment{Port: 1, Link: want}}) {
			t.Errorf("ParseRoute(1/%s) = %v, %v", link, r, err)
		}
	}
}

// Whatever Go's own syntax reads, which earlier versions used, has either the
// same value now or is refused.
func FuzzNumbersKeepTheirMeaning(f *testing.F) {
	for _, s := range []string{"0", "10", "010", "0x10", "0b1", "0o7", "1_0", "0400", "255", "256"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if strings.ContainsAny(s, "/,") || strings.TrimSpace(s) != s {
			return
		}
		old, oldErr := strconv.ParseUint(s, 0, 8)
		r, err := ParseRoute("1/" + s)
		if err != nil {
			return
		}
		want := []byte(s)
		if oldErr == nil {
			want = []byte{byte(old)}
		}
		if got := r[0].(PortSegment).Link; !bytes.Equal(got, want) {
			t.Fatalf("link %q is % X, was % X", s, got, want)
		}
		v, oldErr := strconv.ParseUint(s, 0, 32)
		if p, err := ParsePath("@4/" + s); err == nil && (oldErr != nil || p[1].(LogicalSegment).Value != uint32(v)) {
			t.Fatalf("instance %q is %v, was %d, %v", s, p, v, oldErr)
		}
	})
}

// The reserved logical type 7 is refused by the encoder as by the decoder.
func TestReservedLogicalType(t *testing.T) {
	if b, err := (Path{LogicalSegment{Type: 7, Value: 1}}).Encode(); !errors.Is(err, ErrMalformed) {
		t.Errorf("Encode = % X, %v", b, err)
	}
}
