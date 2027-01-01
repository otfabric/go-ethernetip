// SPDX-License-Identifier: MIT

package number

import (
	"errors"
	"testing"
)

func TestParseUint(t *testing.T) {
	for _, tc := range []struct {
		s    string
		bits int
		want uint64
		ok   bool
	}{
		{"0", 8, 0, true}, {"255", 8, 255, true}, {"256", 8, 0, false},
		{"010", 8, 10, true}, {"08", 8, 8, true},
		{"0x10", 8, 16, true}, {"0XfF", 8, 255, true}, {"0x100", 8, 0, false},
		{"18446744073709551615", 64, 1<<64 - 1, true}, {"18446744073709551616", 64, 0, false},
		{"", 8, 0, false}, {"0x", 8, 0, false}, {"0x0x1", 8, 0, false}, {"x1", 8, 0, false},
		{"0b1", 8, 0, false}, {"0o7", 8, 0, false}, {"1_0", 8, 0, false}, {"0x1_0", 8, 0, false},
		{"+1", 8, 0, false}, {"-1", 8, 0, false}, {" 1", 8, 0, false},
	} {
		got, err := ParseUint(tc.s, tc.bits)
		if (err == nil) != tc.ok || tc.ok && got != tc.want {
			t.Errorf("ParseUint(%q, %d) = %d, %v", tc.s, tc.bits, got, err)
		}
	}
}

func TestParseClear(t *testing.T) {
	for _, s := range []string{"00", "01", "08", "010", "0b1", "0o7", "1_0", "0x_1", "0x1_0", "099999999999999999999999"} {
		if v, err := ParseClear(s, 64); !errors.Is(err, ErrAmbiguous) {
			t.Errorf("ParseClear(%q) = %d, %v", s, v, err)
		}
	}
	for s, want := range map[string]uint64{"0": 0, "10": 10, "0x0010": 16} {
		if v, err := ParseClear(s, 8); err != nil || v != want {
			t.Errorf("ParseClear(%q) = %d, %v", s, v, err)
		}
	}
	for _, s := range []string{"", "x", "256", "0x", "-1", "1.0", "18446744073709551616"} {
		if v, err := ParseClear(s, 8); err == nil || errors.Is(err, ErrAmbiguous) {
			t.Errorf("ParseClear(%q) = %d, %v", s, v, err)
		}
	}
}
