// SPDX-License-Identifier: MIT

package logix

import (
	"bytes"
	"context"
	"errors"
	"runtime"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/client"
	"github.com/otfabric/go-ethernetip/internal/testenv"
	"github.com/otfabric/go-ethernetip/server"
)

// liveTagServer serves a TagServer with a DINT tag Count on loopback and
// returns it with a logix client of it.
func liveTagServer(t *testing.T) (*TagServer, *server.Server, *Client, *client.Client) {
	t.Helper()
	ts := NewTagServer()
	must(t, ts.AddTag("Count", cip.TypeDINT))
	srv, err := server.New(server.WithIOAddress("127.0.0.1:0"))
	must(t, err)
	ts.Attach(srv)
	must(t, srv.Listen("127.0.0.1:0"))
	done := make(chan struct{})
	go func() { _ = srv.Serve(); close(done) }()
	t.Cleanup(func() { _ = srv.Close(); <-done })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := client.Dial(ctx, srv.Addr().String(), client.WithTimeout(300*time.Millisecond))
	must(t, err)
	t.Cleanup(func() { _ = c.Close() })
	return ts, srv, testenv.Must(New(c)), c
}

// TestTagServerCheckWriteLateAllow: a CheckWrite that takes the write after
// the request's connection ended: the write does not take effect.
func TestTagServerCheckWriteLateAllow(t *testing.T) {
	ts, srv, c, _ := liveTagServer(t)
	old, _ := Ints(cip.TypeDINT, 5)
	must(t, ts.Set("Count", old))
	asked := make(chan struct{})
	ts.CheckWrite(func(ctx context.Context, _ string, _ Value) cip.GeneralStatus {
		p, ok := server.PeerOf(ctx)
		if !ok || !srv.Disconnect(p.Conn) {
			t.Error("no peer to disconnect")
		}
		<-ctx.Done()
		close(asked)
		return cip.StatusSuccess
	})
	v, _ := Ints(cip.TypeDINT, 77)
	if err := c.Write(context.Background(), "Count", v); err == nil {
		t.Error("write answered after the connection ended")
	}
	<-asked
	time.Sleep(50 * time.Millisecond)
	if g, _ := ts.Get("Count"); !bytes.Equal(g.Data, old.Data) {
		t.Errorf("Count %x after a late allow, want %x", g.Data, old.Data)
	}
}

// TestTagServerHooksFail: CheckWrite, CheckRead and OnWrite that panic or
// end their goroutine: a panic is answered with 0x10, a Goexit is not
// answered; a refused write leaves the tag, OnWrite's leaves it written;
// the next request is served.
func TestTagServerHooksFail(t *testing.T) {
	for _, exit := range []bool{false, true} {
		fail := func() {
			if exit {
				runtime.Goexit()
			}
			panic(errors.New("stopped by test"))
		}
		for _, hook := range []string{"CheckWrite", "CheckRead", "OnWrite"} {
			t.Run(hook, func(t *testing.T) {
				ts, _, c, _ := liveTagServer(t)
				old, _ := Ints(cip.TypeDINT, 5)
				must(t, ts.Set("Count", old))
				v, _ := Ints(cip.TypeDINT, 77)
				var err error
				switch hook {
				case "CheckWrite":
					ts.CheckWrite(func(context.Context, string, Value) cip.GeneralStatus { fail(); return 0 })
					err = c.Write(context.Background(), "Count", v)
				case "CheckRead":
					ts.CheckRead(func(string) cip.GeneralStatus { fail(); return 0 })
					_, err = c.Read(context.Background(), "Count", 1)
				case "OnWrite":
					ts.OnWrite(func(string) { fail() })
					err = c.Write(context.Background(), "Count", v)
				}
				if st, ok := ethernetip.StatusOf(err); exit && !errors.Is(err, ethernetip.ErrTimeout) ||
					!exit && (!ok || st != cip.StatusDeviceStateConflict) {
					t.Errorf("exit %v: %v", exit, err)
				}
				want := old
				if hook == "OnWrite" {
					want = v
				}
				ts.CheckRead(nil)
				ts.CheckWrite(nil)
				ts.OnWrite(nil)
				g, err := c.Read(context.Background(), "Count", 1)
				if err != nil || !bytes.Equal(g.Data, want.Data) {
					t.Errorf("next read %x %v, want %x", g.Data, err, want.Data)
				}
				// The database is not left locked.
				must(t, ts.Set("Count", old))
			})
		}
	}
}
