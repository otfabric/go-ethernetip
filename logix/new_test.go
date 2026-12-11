// SPDX-License-Identifier: MIT

package logix

import (
	"context"
	"errors"
	"testing"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
)

type nopDoer struct{}

func (nopDoer) Do(context.Context, cip.Request) (cip.Response, error) { return cip.Response{}, nil }

// TestNew (API-R02): New refuses a nil Doer with ErrInvalidOption, and
// otherwise returns the client NewClient returns, with its options.
func TestNew(t *testing.T) {
	if c, err := New(nil); c != nil || !errors.Is(err, ethernetip.ErrInvalidOption) {
		t.Fatalf("New(nil) = %v, %v; want ErrInvalidOption", c, err)
	}
	c, err := New(nopDoer{}, WithMaxData(300))
	if err != nil || c == nil || c.maxData != 300 {
		t.Fatalf("New = %+v, %v", c, err)
	}
}
