// SPDX-License-Identifier: MIT

// Package number reads the unsigned numbers that people write in paths,
// routes and EDS files.
package number

import (
	"strconv"
	"strings"
)

// ParseUint reads s as decimal digits, or as hexadecimal ones after 0x or
// 0X, of up to bits bits. Leading zeros mean nothing: 010 is ten, not the
// eight that strconv.ParseUint with base 0 makes of it, and neither 0b1,
// 0o7 nor 1_000 is a number.
func ParseUint(s string, bits int) (uint64, error) {
	if h, ok := strings.CutPrefix(strings.ToLower(s), "0x"); ok {
		return strconv.ParseUint(h, 16, bits)
	}
	return strconv.ParseUint(s, 10, bits)
}
