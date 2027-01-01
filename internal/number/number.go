// SPDX-License-Identifier: MIT

// Package number reads the unsigned numbers that people write in paths,
// routes and EDS files.
package number

import (
	"errors"
	"strconv"
	"strings"
)

// ErrAmbiguous reports a number that readers disagree about.
var ErrAmbiguous = errors.New("ambiguous number: write it in decimal without a leading zero, or in hex after 0x")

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

// ParseClear is ParseUint for a number that says where a request goes: it
// gives ErrAmbiguous for an ambiguous one, whatever its value. Such a number
// must not name one destination to this package and another to the person, or
// the earlier version, that wrote it.
func ParseClear(s string, bits int) (uint64, error) {
	if Ambiguous(s) {
		return 0, ErrAmbiguous
	}
	return ParseUint(s, bits)
}

// Ambiguous tells whether s is a number that readers disagree about: one with
// a leading zero, which is octal in C and Go and nothing elsewhere, or in
// another notation of Go (0b1, 0o7, 1_000).
func Ambiguous(s string) bool {
	if len(s) > 1 && s[0] == '0' && strings.Trim(s, "0123456789") == "" {
		return true
	}
	if _, err := strconv.ParseUint(s, 0, 64); err != nil {
		return false
	}
	_, err := ParseUint(s, 64)
	return err != nil
}
