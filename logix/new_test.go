// SPDX-License-Identifier: MIT

package logix

import (
	"context"
	"errors"
	"testing"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/client"
	"github.com/otfabric/go-ethernetip/internal/testenv"
)

type nopDoer struct{}

func (nopDoer) Do(context.Context, cip.Request) (cip.Response, error) { return cip.Response{}, nil }

// TestNew (API-R02): New refuses a nil Doer with ErrInvalidOption, and
// otherwise returns a client with its options.
func TestNew(t *testing.T) {
	if c, err := New(nil); c != nil || !errors.Is(err, ethernetip.ErrInvalidOption) {
		t.Fatalf("New(nil) = %v, %v; want ErrInvalidOption", c, err)
	}
	c, err := New(nopDoer{}, WithMaxData(300))
	if err != nil || c == nil || c.maxData != 300 {
		t.Fatalf("New = %+v, %v", c, err)
	}
}

// sizedDoer is a Doer with a connection size, as a *client.Conn.
type sizedDoer struct {
	nopDoer
	size uint16
}

func (d sizedDoer) Options() client.ConnectionOptions { return client.ConnectionOptions{Size: d.size} }

// TestNewClientConnSize: over a Class 3 connection smaller than the
// default allows, requests carry at most its size less 40 octets;
// WithMaxData still overrides it, and larger connections keep 480.
func TestNewClientConnSize(t *testing.T) {
	for _, tc := range []struct {
		size uint16
		opts []ClientOption
		want int
	}{
		{300, nil, 260},
		{500, nil, 460},
		{520, nil, 480},
		{4000, nil, 480},
		{100, nil, 480}, // 60 is below the 64-octet floor of WithMaxData
		{300, []ClientOption{WithMaxData(200)}, 200},
	} {
		if got := testenv.Must(New(sizedDoer{size: tc.size}, tc.opts...)).maxData; got != tc.want {
			t.Errorf("connection of %d octets: maxData %d, want %d", tc.size, got, tc.want)
		}
	}
}
