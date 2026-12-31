// SPDX-License-Identifier: MIT

package logix

import (
	"context"
	"errors"
	"slices"
	"testing"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
)

func statusOf(err error) cip.GeneralStatus {
	var e *ethernetip.CIPError
	if errors.As(err, &e) {
		return e.Status
	}
	return cip.StatusSuccess
}

// Intercept sees each read and write of a tag there is, by the name of the
// request and that of its storage; the answer is what it returns.
func TestTagServerIntercept(t *testing.T) {
	ts, _, c, _ := liveTagServer(t)
	must(t, ts.AddTag("Hidden", cip.TypeDINT))
	must(t, ts.SetAccess("Hidden", AccessNone))
	must(t, ts.AddAlias("Program:Main.Other", "Count"))
	var seen []TagRequest
	ts.Intercept(func(_ context.Context, r TagRequest, serve func() cip.Response) cip.Response {
		seen = append(seen, r)
		if len(seen) == 3 {
			return cip.Response{Status: cip.StatusResourceUnavailable}
		}
		return serve()
	})
	if err := c.Write(ctx, "count", dint(t, 5)); err != nil {
		t.Fatal(err)
	}
	if v, err := c.Read(ctx, "Program:Main.Other", 1); err != nil || !slices.Equal(v.Data, dint(t, 5).Data) {
		t.Fatalf("read: %v %v", v, err)
	}
	if err := c.Write(ctx, "Count", dint(t, 6)); statusOf(err) != cip.StatusResourceUnavailable {
		t.Errorf("refused by Intercept: %v", err)
	}
	if v, _ := ts.Get("Count"); !slices.Equal(v.Data, dint(t, 5).Data) {
		t.Errorf("a write that was not served changed the tag: %v", v)
	}
	for _, tag := range []string{"Hidden", "None", "Count.x"} {
		if _, err := c.Read(ctx, tag, 1); statusOf(err) == cip.StatusSuccess {
			t.Errorf("%s: %v", tag, err)
		}
	}
	want := []TagRequest{{"Count", "Count", cip.ServiceWriteTag}, {"Program:Main.Other", "Count", cip.ServiceReadTag}, {"Count", "Count", cip.ServiceWriteTag}}
	if !slices.Equal(seen, want) {
		t.Errorf("seen %v", seen)
	}
	if !seen[0].Write() || seen[1].Write() {
		t.Error("Write")
	}
	// The checks of the tag come with serve.
	must(t, ts.SetAccess("Count", AccessReadOnly))
	if err := c.Write(ctx, "Count", dint(t, 7)); statusOf(err) != cip.StatusPrivilegeViolation || len(seen) != 4 {
		t.Errorf("read only: %v", err)
	}
	ts.Intercept(nil)
	if _, err := c.Read(ctx, "Count", 1); err != nil || len(seen) != 4 {
		t.Errorf("without Intercept: %v", err)
	}
}

// A request that waits while the database is replaced touches neither the old
// nor the new one.
func TestTagServerInterceptReplaced(t *testing.T) {
	ts, _, c, _ := liveTagServer(t)
	ts.Intercept(func(_ context.Context, _ TagRequest, serve func() cip.Response) cip.Response {
		with := NewTagServer()
		must(t, with.AddTag("Count", cip.TypeDINT))
		must(t, ts.Replace(with))
		return serve()
	})
	if err := c.Write(ctx, "Count", dint(t, 9)); statusOf(err) != cip.StatusDeviceStateConflict {
		t.Errorf("write: %v", err)
	}
	if _, err := c.Read(ctx, "Count", 1); statusOf(err) != cip.StatusDeviceStateConflict {
		t.Errorf("read: %v", err)
	}
	if v, _ := ts.Get("Count"); !slices.Equal(v.Data, dint(t, 0).Data) {
		t.Errorf("written into the new database: %v", v)
	}
}
