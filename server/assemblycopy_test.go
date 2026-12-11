// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"testing"
)

// TestAssemblyDataCopied (SAFE-R02): SetData copies the data it is given,
// and Data returns a copy: writing into either slice afterwards changes
// nothing the assembly holds.
func TestAssemblyDataCopied(t *testing.T) {
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.AddAssembly(100, AssemblyInput, 4)
	if err != nil {
		t.Fatal(err)
	}
	src := []byte{1, 2, 3, 4}
	if err := a.SetData(src); err != nil {
		t.Fatal(err)
	}
	src[0] = 0xFF
	got := a.Data()
	if !bytes.Equal(got, []byte{1, 2, 3, 4}) {
		t.Fatalf("Data after the caller reused its slice = %x", got)
	}
	got[1] = 0xFF
	if again := a.Data(); !bytes.Equal(again, []byte{1, 2, 3, 4}) {
		t.Fatalf("Data after the caller wrote into a returned copy = %x", again)
	}
}
