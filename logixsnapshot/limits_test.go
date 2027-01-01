// SPDX-License-Identifier: MIT

package logixsnapshot

import (
	"errors"
	"strings"
	"testing"
)

// A file of MaxFile octets is read, and one more is refused: as too large,
// whatever the last octet is.
func TestParseFileLimit(t *testing.T) {
	if testing.Short() {
		t.Skip("files of 32 MiB")
	}
	text := minimal("", minimalTag("T", `"type": "DINT", `, "0"))
	space := strings.Repeat(" ", MaxFile-len(text))
	if _, err := Parse(strings.NewReader(text + space)); err != nil {
		t.Errorf("%d octets: %v", MaxFile, err)
	}
	for _, last := range []string{" ", "x", "\x00"} {
		if s, err := Parse(strings.NewReader(text + space + last)); !errors.Is(err, ErrLimit) || s != nil {
			t.Errorf("one octet more, %q: %v, want ErrLimit", last, err)
		}
	}
}
