// SPDX-License-Identifier: MIT

package testenv

// Must returns v, and panics when err is not nil: for a constructor whose
// arguments a test knows to be right.
func Must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
