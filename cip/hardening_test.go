// SPDX-License-Identifier: MIT

package cip

import (
	"errors"
	"reflect"
	"testing"
)

// The numbers of a path and a route are decimal or hex, never octal.
func TestPathNumbers(t *testing.T) {
	p, err := ParsePath("@0x04/0100/03")
	want := Path{ClassSegment(4), LogicalSegment{Type: LogicalInstance, Value: 100}, LogicalSegment{Type: LogicalAttribute, Value: 3}}
	if err != nil || !reflect.DeepEqual(p, want) {
		t.Errorf("ParsePath = %v, %v", p, err)
	}
	for _, s := range []string{"@0b1/1", "@4/0o1", "@4/1_0"} {
		if p, err := ParsePath(s); !errors.Is(err, ErrMalformed) {
			t.Errorf("ParsePath(%s) = %v, %v", s, p, err)
		}
	}
	r, err := ParseRoute("01/010")
	if err != nil || !reflect.DeepEqual(r, Path{PortSegment{Port: 1, Link: []byte{10}}}) {
		t.Errorf("ParseRoute = %v, %v", r, err)
	}
}

// The reserved logical type 7 is refused by the encoder as by the decoder.
func TestReservedLogicalType(t *testing.T) {
	if b, err := (Path{LogicalSegment{Type: 7, Value: 1}}).Encode(); !errors.Is(err, ErrMalformed) {
		t.Errorf("Encode = % X, %v", b, err)
	}
}
