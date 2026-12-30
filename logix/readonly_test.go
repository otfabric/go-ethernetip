// SPDX-License-Identifier: MIT

package logix

import (
	"errors"
	"reflect"
	"testing"

	"github.com/otfabric/go-ethernetip/cip"
)

func TestBindReadOnly(t *testing.T) {
	ts, c, _ := boundServer(t)
	b, err := BindReadOnly[int32](t.Context(), c, "Count")
	if err != nil {
		t.Fatal(err)
	}
	want, err := bound[int32](t, c, "Count").Read(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if v, err := b.Read(t.Context()); err != nil || v != want || b.Tag() != "Count" {
		t.Errorf("%v of %s, %v", v, b.Tag(), err)
	}
	// There is nothing to write with, for a caller of any package.
	rt := reflect.TypeOf(b)
	for i := range rt.NumMethod() {
		if n := rt.Method(i).Name; n != "Read" && n != "Tag" {
			t.Errorf("a read-only binding has the method %s", n)
		}
	}
	if _, err := BindReadOnly[int16](t.Context(), c, "Count"); !errors.Is(err, ErrMismatch) {
		t.Errorf("another type: %v", err)
	}
	if err := ts.AddTag("New", cip.TypeDINT); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Read(t.Context()); !errors.Is(err, ErrChanged) {
		t.Errorf("after a change: %v", err)
	}
}
