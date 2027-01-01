// SPDX-License-Identifier: MIT

package client

import (
	"bytes"
	"testing"

	"github.com/otfabric/go-ethernetip/cip"
)

// TestResponseDataOwned (SAFE-R02): the data a request returns belongs to
// the caller. It is not changed by the next requests on the session, and
// writing into it changes nothing the client returns later; for
// unconnected and connected (Class 3) requests alike.
func TestResponseDataOwned(t *testing.T) {
	_, addr := startServer(t)
	c := dialT(t, addr)
	ctx := ctxT(t)
	cn, err := c.OpenConnection(ctx, ConnectionOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cn.Shutdown(ctx) }()
	for _, tc := range []struct {
		name string
		get  func(attribute uint16) ([]byte, error)
	}{
		{"unconnected", func(a uint16) ([]byte, error) { return c.GetAttributeSingle(ctx, cip.ClassIdentity, 1, a) }},
		{"Class 3", func(a uint16) ([]byte, error) { return cn.GetAttributeSingle(ctx, cip.ClassIdentity, 1, a) }},
		{"Do", func(a uint16) ([]byte, error) {
			r, err := c.Do(ctx, cip.Request{Service: cip.ServiceGetAttributeSingle, Path: cip.AttributePath(cip.ClassIdentity, 1, a)})
			return r.Data, err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			name, err := tc.get(7) // product name
			if err != nil {
				t.Fatal(err)
			}
			want := append([]byte(nil), name...)
			for range 4 {
				if _, err := tc.get(1); err != nil { // vendor ID: other data on the same session
					t.Fatal(err)
				}
			}
			if !bytes.Equal(name, want) {
				t.Fatalf("data of a request changed by the next requests: %x, want %x", name, want)
			}
			for i := range name {
				name[i] = 0xFF
			}
			again, err := tc.get(7)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(again, want) {
				t.Fatalf("data after the caller wrote into an earlier reply = %x, want %x", again, want)
			}
		})
	}
}
