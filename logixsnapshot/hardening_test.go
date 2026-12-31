// SPDX-License-Identifier: MIT

package logixsnapshot

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/client"
	"github.com/otfabric/go-ethernetip/logix"
)

// A client that opens its session with the first request takes a snapshot
// as one that is connected does.
func TestTakeConnects(t *testing.T) {
	f := serve(t)
	c, err := client.New(f.c.RemoteAddr().String(), client.WithAutoReconnect())
	must(t, err)
	defer func() { _ = c.Close() }()
	s, err := Take(f.ctx, c, Options{Tags: []string{"Grid"}})
	must(t, err)
	if s.Controller == nil || s.Tags[0].Value.Unreadable != nil {
		t.Errorf("%+v", s)
	}
}

// restless has another session after every request.
type restless struct {
	client.Doer
	n *int
}

func (d restless) Session() uint32     { return uint32(*d.n) }
func (d restless) LocalAddr() net.Addr { return nil }
func (d restless) Do(ctx context.Context, req cip.Request) (cip.Response, error) {
	*d.n++
	return d.Doer.Do(ctx, req)
}

// A connection that is opened again and again gives no snapshot, and Take
// does not ask for ever.
func TestTakeOnARestlessConnection(t *testing.T) {
	f := serve(t)
	n := 0
	if _, err := Take(f.ctx, restless{f.c, &n}, Options{Tags: []string{"Grid"}}); !errors.Is(err, logix.ErrChanged) || n > 5 {
		t.Errorf("Take = %v after %d requests", err, n)
	}
}
