// SPDX-License-Identifier: MIT

package e2e

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/client"
	"github.com/otfabric/go-ethernetip/encap"
	"github.com/otfabric/go-ethernetip/server"
)

// TestClientAllowListsEndToEnd: a scanner whose client may open only the
// exclusive owner connection of the test adapter and send only what that
// needs: the connection opens, exchanges and closes; an input-only
// connection, a write and ListIdentity are refused before they reach the
// adapter, each with an event; Close leaves out UnRegisterSession.
func TestClientAllowListsEndToEnd(t *testing.T) {
	var mu sync.Mutex
	var ops []server.Operation
	a := startAdapter(t, server.WithAuthorizer(func(_ context.Context, op server.Operation) error {
		mu.Lock()
		ops = append(ops, op)
		mu.Unlock()
		return nil
	}))
	var events []client.SecurityEvent
	c := dial(t, a.addr,
		client.WithAllowedCommands(encap.CommandRegisterSession, encap.CommandSendRRData),
		client.WithAllowedServices(cip.ServiceForwardOpen, cip.ServiceLargeForwardOpen, cip.ServiceForwardClose, cip.ServiceGetAttributeSingle),
		client.WithAllowedConnections(cip.Path{cip.ClassSegment(cip.ClassAssembly), cip.InstanceSegment(asmConfig),
			cip.ConnectionPointSegment(asmOutput), cip.ConnectionPointSegment(asmInput)}),
		client.WithSecurityEvents(func(e client.SecurityEvent) {
			mu.Lock()
			events = append(events, e)
			mu.Unlock()
		}))
	s := newScanner(t, c)
	ctx := ctxT(t)

	// The allowed connection, with its key and configuration data.
	cfg := exclusiveOwner(5 * time.Millisecond)
	cfg.Key = &cip.KeySegment{VendorID: testIdentity.VendorID}
	cfg.ConfigData = bytes.Repeat([]byte{7}, configSize)
	io, err := s.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	out := bytes.Repeat([]byte{3}, ioSize)
	if err := io.SetOutput(out); err != nil {
		t.Fatal(err)
	}
	eventually(t, 3*time.Second, "output echoed to input", func() bool {
		in, _, _ := io.Input()
		return bytes.Equal(in, out)
	})

	// An input-only connection to the same input is another path.
	inputOnly := exclusiveOwner(5 * time.Millisecond)
	inputOnly.OutputInstance, inputOnly.OutputSize = asmInputOnly, 0
	if _, err := s.Open(ctx, inputOnly); !errors.Is(err, ethernetip.ErrRefused) {
		t.Errorf("input-only: %v", err)
	}
	if err := c.SetAttributeSingle(ctx, cip.ClassIdentity, 1, 7, []byte{1}); !errors.Is(err, ethernetip.ErrRefused) {
		t.Errorf("write: %v", err)
	}
	if _, err := c.ListIdentity(ctx); !errors.Is(err, ethernetip.ErrRefused) {
		t.Errorf("ListIdentity: %v", err)
	}
	if err := io.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	session := c.Session()
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	defer mu.Unlock()
	opens := 0
	for _, op := range ops {
		switch {
		case op.Kind == server.OpForwardOpen:
			opens++
			if op.Open.Consumed != asmOutput {
				t.Errorf("the adapter got a Forward_Open for %d", op.Open.Consumed)
			}
		case op.Kind == server.OpDiscovery, op.Kind == server.OpRequest && op.Request.Service == cip.ServiceSetAttributeSingle:
			t.Errorf("the adapter was asked %s %s", op.Kind, op.Command)
		}
	}
	if opens != 1 {
		t.Errorf("%d Forward_Opens reached the adapter", opens)
	}
	want := []struct {
		list client.AllowList
		cmd  encap.Command
	}{
		{client.ListConnections, encap.CommandSendRRData},
		{client.ListServices, encap.CommandSendRRData},
		{client.ListCommands, encap.CommandListIdentity},
		{client.ListCommands, encap.CommandUnRegisterSession},
	}
	if len(events) != len(want) {
		t.Fatalf("%d events, want %d: %v", len(events), len(want), events)
	}
	for i, e := range events {
		var re *client.RefusedError
		if e.Kind != client.EventRefused || e.Session != session || e.Target != a.addr || !errors.As(e.Err, &re) ||
			re.List != want[i].list || re.Command != want[i].cmd {
			t.Errorf("event %d: %+v, want %s %s", i, e, want[i].list, want[i].cmd)
		}
	}
}
