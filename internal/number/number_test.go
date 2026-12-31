// SPDX-License-Identifier: MIT

package number

import "testing"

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
