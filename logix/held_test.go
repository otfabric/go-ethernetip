// SPDX-License-Identifier: MIT

package logix

import (
	"context"
	"errors"
	"testing"

	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/internal/held"
	"github.com/otfabric/go-ethernetip/internal/testenv"
)

// noDo fails the test for every request.
type noDo struct{ t *testing.T }

func (d noDo) Do(_ context.Context, req cip.Request) (cip.Response, error) {
	d.t.Errorf("request %v of %x", req.Service, req.Path)
	return cip.Response{}, errors.New("no request expected")
}

// With held.Only a template comes from what the client holds, without a
// request, or not at all.
func TestTemplateHeldOnly(t *testing.T) {
	c := testenv.Must(New(noDo{t}))
	c.templates[0x200] = &Template{ID: 0x200, Name: "Limits"}
	ctx := held.Only(context.Background())
	if got, err := c.Template(ctx, 0x200); err != nil || got.Name != "Limits" {
		t.Errorf("held: %+v, %v", got, err)
	}
	if got, err := c.Template(ctx, StringTemplate().ID); err != nil || got.Name != StringTemplate().Name {
		t.Errorf("STRING: %+v, %v", got, err)
	}
	if got, err := c.Template(ctx, 0x201); got != nil || !errors.Is(err, held.ErrNotHeld) {
		t.Errorf("not held: %+v, %v", got, err)
	}
}
