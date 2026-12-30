// SPDX-License-Identifier: MIT

//go:build interop

package interop

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/otfabric/go-ethernetip/cip"
	eipclient "github.com/otfabric/go-ethernetip/client"
	"github.com/otfabric/go-ethernetip/logix"
)

// motor is the structure of the logix-structures fixture.
type motor struct {
	Enabled, Faulted bool
	Speed            int32
	Current          float32
	Setpoints        [4]int16
	Label            string
}

// TestTypedAccessToCBSigma binds Go types to the tags of cB-Sigma's enip,
// whose tag list, templates and structure octets are its own. The test
// connects from this process, through a port published on loopback.
func TestTypedAccessToCBSigma(t *testing.T) {
	requireAdapter(t, "cbsigma")
	const dir, name = "go->ref", "cbsigma"
	srv := startServer(t, image(name), []string{"-p", "127.0.0.1::44818"}, "server", "--fixture", "/fixtures/logix-structures/fixture.json")
	port, err := dockerOut("port", srv.name, "44818/tcp")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	d, err := eipclient.Dial(ctx, strings.TrimSpace(strings.Split(port, "\n")[0]), eipclient.WithRoute(cip.Path{cip.PortSegment{Port: 1, Link: []byte{0}}}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	c := logix.NewClient(d, logix.WithExternalAccess())
	pump := motor{Enabled: true, Speed: 1500, Current: 2.5, Setpoints: [4]int16{10, 20, 30, 40}, Label: "pump"}

	t.Run("ChangeMark", func(t *testing.T) {
		notApplicable("Logix change detection (class 0xAC)", dir, name, "the server has no object of class 0xAC; Bind refuses without WithoutChangeCheck")
		if _, err := logix.Bind[motor](ctx, c, "Pump"); !errors.Is(err, logix.ErrNoChangeMark) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("Browse", func(t *testing.T) {
		record(t, "Logix tag list with external access (attribute 10)", dir, name, "")
		tags, err := c.Browse(ctx)
		if err != nil {
			t.Fatal(err)
		}
		kinds := map[string]logix.TagKind{}
		for _, tg := range tags {
			kinds[tg.Name] = tg.Kind
			if tg.Access != logix.AccessReadWrite {
				t.Errorf("%s: access %s", tg.Name, tg.Access)
			}
		}
		if kinds["Pump"] != logix.KindRestricted || kinds["Message"] != logix.KindPredefined || kinds["Flags"] != logix.KindAtomic {
			t.Fatalf("%v", kinds)
		}
	})
	t.Run("Whole", func(t *testing.T) {
		notApplicable("Logix structure as a Go type, whole", dir, name, "the fixture's structure has a STRING member: 1756-PM020H (pages 33 and 37) does not allow access to it as a whole, and Bind refuses it")
		if _, err := logix.Bind[motor](ctx, c, "Pump", logix.WithoutChangeCheck()); !errors.Is(err, logix.ErrAccess) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("Element", func(t *testing.T) {
		record(t, "Logix element of an array of structures as a Go type, by member", dir, name, "element 0 only: enip v0.2.1 keeps one index for a whole path and applies it to the last member, so Fans[1].Speed is answered 0xFF/0x2105 (its own client and gologix get the same)")
		b, err := logix.Bind[motor](ctx, c, "Fans[0]", logix.WithoutChangeCheck(), logix.ByMember())
		if err != nil {
			t.Fatal(err)
		}
		want := motor{Faulted: true, Speed: 600, Current: 0.75, Setpoints: [4]int16{1, 2, 3, 4}, Label: "fan-a"}
		if v, err := b.Read(ctx); err != nil || v != want {
			t.Fatalf("%+v %v", v, err)
		}
	})
	t.Run("ByMember", func(t *testing.T) {
		record(t, "Logix structure as a Go type, by member", dir, name, "one Multiple Service Packet; only the members named are written")
		b, err := logix.Bind[motor](ctx, c, "Pump", logix.WithoutChangeCheck(), logix.ByMember())
		if err != nil {
			t.Fatal(err)
		}
		before, err := b.Read(ctx)
		if err != nil || before != pump {
			t.Fatalf("%+v %v", before, err)
		}
		rs, err := b.WriteMembers(ctx, motor{Enabled: true, Speed: 42, Label: "ignored"}, "Enabled", "Speed")
		if err != nil || len(rs) != 2 || rs[0].Outcome != logix.OutcomeWritten || rs[1].Outcome != logix.OutcomeWritten {
			t.Fatalf("%+v %v", rs, err)
		}
		before.Enabled, before.Speed = true, 42
		if v, err := b.Read(ctx); err != nil || v != before {
			t.Fatalf("%+v %v, want %+v", v, err, before)
		}
	})
	t.Run("Several", func(t *testing.T) {
		record(t, "Logix several tags, one outcome each", dir, name, "an unknown tag and a wrong type do not hold back the others")
		one, err := logix.Ints(cip.TypeDINT, 9)
		if err != nil {
			t.Fatal(err)
		}
		ws, err := c.WriteTags(ctx, []logix.TagWrite{{Tag: "Flags", Value: one}, {Tag: "Absent", Value: one}, {Tag: "Pump.Speed", Value: one}})
		if err != nil || ws[0].Outcome != logix.OutcomeWritten || ws[1].Outcome != logix.OutcomeRefused || ws[2].Outcome != logix.OutcomeWritten {
			t.Fatalf("%+v %v", ws, err)
		}
		rs, err := c.ReadTags(ctx, []logix.TagRead{{Tag: "Flags", Count: 1}, {Tag: "Absent", Count: 1}, {Tag: "Pump.Speed", Count: 1}})
		if err != nil || rs[0].Err != nil || rs[1].Err == nil || rs[2].Err != nil {
			t.Fatalf("%+v %v", rs, err)
		}
		for _, i := range []int{0, 2} {
			if x, err := rs[i].Value.Int(0); err != nil || x != 9 {
				t.Errorf("%s: %d %v", rs[i].Tag, x, err)
			}
		}
	})
}
