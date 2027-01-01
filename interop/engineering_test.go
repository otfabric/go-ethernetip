// SPDX-License-Identifier: MIT

//go:build interop

package interop

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	eipclient "github.com/otfabric/go-ethernetip/client"
	"github.com/otfabric/go-ethernetip/internal/testenv"
	"github.com/otfabric/go-ethernetip/logix"
)

// limits and axis are the structures of the logix-engineering fixture.
type limits struct {
	Enabled, Tripped bool
	High, Low        float32
}

type axis struct {
	Position float32
	Cycles   int32
	Samples  [3]int16
	Mode     int8
	Travel   limits
	Zones    [2]limits
	Station  int16
}

// dialServer starts a reference server and connects this process to it,
// through a port published on loopback and the route to slot 0.
func dialServer(t *testing.T, name, fixture string) (context.Context, *eipclient.Client) {
	t.Helper()
	srv := startServer(t, image(name), []string{"-p", "127.0.0.1::44818"}, "server", "--fixture", "/fixtures/"+fixture+"/fixture.json")
	port, err := dockerOut("port", srv.name, "44818/tcp")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)
	d, err := eipclient.Dial(ctx, strings.TrimSpace(strings.Split(port, "\n")[0]), eipclient.WithRoute(cip.Path{cip.PortSegment{Port: 1, Link: []byte{0}}}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return ctx, d
}

// TestTypedAccessToServers binds Go types to the atomic tags of every
// reference server with a tag list, and reads and writes several tags with
// one outcome each.
func TestTypedAccessToServers(t *testing.T) {
	for _, name := range []string{"cpppo", "libplctag", "gologix", "cbsigma"} {
		t.Run(name, func(t *testing.T) {
			requireAdapter(t, name)
			t.Parallel()
			ctx, d := dialServer(t, name, "logix")
			c := testenv.Must(logix.New(d))
			t.Run("Bind", func(t *testing.T) {
				note, noMark := "WithoutChangeCheck: the server has no object of class 0xAC", logix.ErrNoChangeMark
				if name == "cpppo" {
					// The manual (page 52) has the number of attributes
					// before them; cpppo 6.1.0 leaves it out.
					note, noMark = "WithoutChangeCheck: cpppo's class 0xAC answers without the number of attributes", ethernetip.ErrProtocol
				}
				record(t, "Logix tag as a Go type", "go->ref", name, note)
				if _, err := logix.Bind[int32](ctx, c, "Counter"); !errors.Is(err, noMark) {
					t.Fatalf("change check: %v, want %v", err, noMark)
				}
				if _, err := logix.Bind[float32](ctx, c, "Counter", logix.WithoutChangeCheck()); !errors.Is(err, logix.ErrMismatch) {
					t.Fatalf("a DINT as a float32: %v", err)
				}
				b, err := logix.Bind[int32](ctx, c, "Counter", logix.WithoutChangeCheck())
				if err != nil {
					t.Fatal(err)
				}
				if v, err := b.Read(ctx); err != nil || v != 42 {
					t.Fatalf("%d %v", v, err)
				}
				if name == "libplctag" {
					// ab_server has no attribute 10: the binding reads,
					// and writes only when told to leave it to the server.
					record(t, "Logix write to a tag of unknown access: refused before it is sent", "go->ref", name, "ab_server answers 0x14 for the external access; written WithoutAccessCheck")
					if err := b.Write(ctx, -77); !errors.Is(err, logix.ErrAccess) || logix.OutcomeOf(err) != logix.OutcomeNotSent {
						t.Fatalf("a write to a tag of unknown access: %v", err)
					}
					if v, err := b.Read(ctx); err != nil || v != 42 {
						t.Fatalf("%d %v after the refused write", v, err)
					}
					if b, err = logix.Bind[int32](ctx, c, "Counter", logix.WithoutChangeCheck(), logix.WithoutAccessCheck()); err != nil {
						t.Fatal(err)
					}
				}
				if err := b.Write(ctx, -77); err != nil {
					t.Fatal(err)
				}
				if v, err := b.Read(ctx); err != nil || v != -77 {
					t.Fatalf("%d %v", v, err)
				}
			})
			v, err := logix.Ints(cip.TypeDINT, 5)
			if err != nil {
				t.Fatal(err)
			}
			check := func(t *testing.T, rs []logix.Result, want map[int]int64) {
				t.Helper()
				for i, w := range want {
					if x, err := rs[i].Value.Int(0); rs[i].Err != nil || err != nil || x != w {
						t.Errorf("%s: %d %v %v, want %d", rs[i].Tag, x, rs[i].Err, err, w)
					}
				}
			}
			const several = "Logix several tags, one outcome each"
			if name == "gologix" {
				// gologix serves a Multiple Service Packet only over
				// Class 3, and closes the connection on an unknown tag.
				cn, err := d.OpenConnection(ctx, eipclient.ConnectionOptions{})
				if err != nil {
					t.Fatal(err)
				}
				c := testenv.Must(logix.New(cn))
				t.Run("Several", func(t *testing.T) {
					record(t, several, "go->ref", name, "over Class 3; without an unknown tag, on which gologix closes the connection")
					ws, err := c.WriteTags(ctx, []logix.TagWrite{{Tag: "Counter", Value: v}})
					if err != nil || len(ws) != 1 || ws[0].Outcome != logix.OutcomeWritten {
						t.Fatalf("%+v %v", ws, err)
					}
					rs, err := c.ReadTags(ctx, []logix.TagRead{{Tag: "Counter", Count: 1}, {Tag: "Small", Count: 1}})
					if err != nil || len(rs) != 2 {
						t.Fatalf("%+v %v", rs, err)
					}
					check(t, rs, map[int]int64{0: 5, 1: -7})
				})
				t.Run("NoAnswer", func(t *testing.T) {
					record(t, "Logix write without an answer: outcome unknown", "go->ref", name, "gologix closes the connection on the unknown tag beside it")
					ws, err := c.WriteTags(ctx, []logix.TagWrite{{Tag: "Counter", Value: v}, {Tag: "Absent", Value: v}})
					if !errors.Is(err, ethernetip.ErrConnectionLost) || len(ws) != 2 {
						t.Fatalf("%+v %v", ws, err)
					}
					for _, w := range ws {
						if w.Outcome != logix.OutcomeUnknown || !errors.Is(w.Err, logix.ErrOutcomeUnknown) {
							t.Errorf("%s: %s %v", w.Tag, w.Outcome, w.Err)
						}
					}
				})
				return
			}
			t.Run("Several", func(t *testing.T) {
				record(t, several, "go->ref", name, "an unknown tag among them")
				ws, err := c.WriteTags(ctx, []logix.TagWrite{{Tag: "Counter", Value: v}, {Tag: "Absent", Value: v}})
				if err != nil || len(ws) != 2 || ws[0].Outcome != logix.OutcomeWritten || ws[1].Outcome != logix.OutcomeRefused {
					t.Fatalf("%+v %v", ws, err)
				}
				rs, err := c.ReadTags(ctx, []logix.TagRead{{Tag: "Counter", Count: 1}, {Tag: "Absent", Count: 1}, {Tag: "Small", Count: 1}})
				if err != nil || len(rs) != 3 || rs[1].Err == nil {
					t.Fatalf("%+v %v", rs, err)
				}
				check(t, rs, map[int]int64{0: 5, 2: -7})
			})
		})
	}
}

// TestWholeStructuresCBSigma binds nested structures as a whole, program
// tags and a read-only tag of cB-Sigma's enip.
func TestWholeStructuresCBSigma(t *testing.T) {
	requireAdapter(t, "cbsigma")
	const dir, name = "go->ref", "cbsigma"
	ctx, d := dialServer(t, name, "logix-engineering")
	c := testenv.Must(logix.New(d, logix.WithExternalAccess()))
	unchecked := logix.WithoutChangeCheck() // enip has no class 0xAC
	press := axis{Position: 12.5, Cycles: -3, Samples: [3]int16{100, -200, 300}, Mode: -1, Station: 7,
		Travel: limits{Enabled: true, High: 100.5, Low: -100.5},
		Zones:  [2]limits{{Enabled: true, Tripped: true, High: 10}, {Tripped: true, High: 20, Low: 10.25}}}

	t.Run("Browse", func(t *testing.T) {
		record(t, "Logix tag list of all programs, with a read-only tag", dir, name, "")
		tags, err := c.Browse(ctx)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]logix.BrowsedTag{}
		for _, tg := range tags {
			got[tg.Name] = tg
		}
		for tag, kind := range map[string]logix.TagKind{"Press": logix.KindStruct, "Axes": logix.KindStruct, "Recipe": logix.KindAtomic,
			"Program:Main": logix.KindProgram, "Program:Main.Drive": logix.KindStruct, "Program:Main.Step": logix.KindAtomic, "Program:Aux.Step": logix.KindAtomic} {
			if got[tag].Kind != kind {
				t.Errorf("%s: %+v, want %s", tag, got[tag], kind)
			}
		}
		if got["Recipe"].Access != logix.AccessReadOnly || got["Batch"].Access != logix.AccessReadWrite {
			t.Errorf("access: Recipe %s, Batch %s", got["Recipe"].Access, got["Batch"].Access)
		}
	})
	t.Run("Whole", func(t *testing.T) {
		record(t, "Logix structure as a Go type, whole", dir, name, "nested structures; written whole and read back by member")
		b, err := logix.Bind[axis](ctx, c, "Press", unchecked)
		if err != nil {
			t.Fatal(err)
		}
		if v, err := b.Read(ctx); err != nil || v != press {
			t.Fatalf("%+v %v", v, err)
		}
		want := press
		want.Cycles, want.Travel.Tripped, want.Zones[1].Low, want.Samples[2] = 77, true, -0.5, -9
		if err := b.Write(ctx, want); err != nil {
			t.Fatal(err)
		}
		if v, err := b.Read(ctx); err != nil || v != want {
			t.Fatalf("%+v %v", v, err)
		}
		// The server's own idea of the members, not our layout.
		rs, err := c.ReadTags(ctx, []logix.TagRead{{Tag: "Press.Cycles", Count: 1}, {Tag: "Press.Travel.Tripped", Count: 1}, {Tag: "Press.Samples[2]", Count: 1}, {Tag: "Press.Station", Count: 1}})
		if err != nil {
			t.Fatal(err)
		}
		for i, n := range []int64{77, 1, -9, 7} {
			var x int64
			var on bool
			if rs[i].Value.Type == cip.TypeBOOL {
				if on, err = rs[i].Value.Bool(0); on {
					x = 1
				}
			} else {
				x, err = rs[i].Value.Int(0)
			}
			if rs[i].Err != nil || err != nil || x != n {
				t.Errorf("%s: %d %v %v, want %d", rs[i].Tag, x, rs[i].Err, err, n)
			}
		}
	})
	t.Run("Array", func(t *testing.T) {
		record(t, "Logix array of structures as a Go type, whole", dir, name, "")
		b, err := logix.Bind[[2]axis](ctx, c, "Axes", unchecked)
		if err != nil {
			t.Fatal(err)
		}
		v, err := b.Read(ctx)
		if err != nil || v[0].Cycles != 10 || v[1].Cycles != 20 || v[1].Position != -2.25 || v[1].Zones[1].Low != 12.25 {
			t.Fatalf("%+v %v", v, err)
		}
		e, err := logix.Bind[axis](ctx, c, "Axes[1]", unchecked)
		if err != nil {
			t.Fatal(err)
		}
		if one, err := e.Read(ctx); err != nil || one != v[1] {
			t.Fatalf("%+v %v", one, err)
		}
	})
	// enip v0.2.1 keeps one element index for a path and applies it to the
	// last member, so it answers with success from another element. This is
	// its defect and no evidence of interoperability: it is recorded as not
	// applicable, and the test fails when enip answers rightly.
	t.Run("WrongElement", func(t *testing.T) {
		notApplicable("Logix member of an array element, by name", dir, name,
			"reference defect: enip v0.2.1 refuses Axes[1].Cycles (0xFF/0x2105) and answers Axes[1].Samples[2] with success from Axes[0]")
		if _, err := c.Read(ctx, "Axes[1].Cycles", 1); err == nil {
			t.Error("Axes[1].Cycles is answered: enip is fixed, test the case")
		}
		v, err := c.Read(ctx, "Axes[1].Samples[2]", 1)
		if err != nil {
			t.Fatal(err)
		}
		if x, err := v.Int(0); err != nil || x != 3 {
			t.Errorf("Axes[1].Samples[2] = %d %v, was 3 (of Axes[0]; 6 is right): enip changed, test the case", x, err)
		}
	})
	t.Run("Program", func(t *testing.T) {
		record(t, "Logix program tag as a Go type", dir, name, "")
		b, err := logix.Bind[axis](ctx, c, "Program:Main.Drive", unchecked)
		if err != nil {
			t.Fatal(err)
		}
		if v, err := b.Read(ctx); err != nil || v.Cycles != 99 || v.Travel.Low != -97.5 {
			t.Fatalf("%+v %v", v, err)
		}
		s, err := logix.Bind[int32](ctx, c, "Program:Aux.Step", unchecked)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Write(ctx, 41); err != nil {
			t.Fatal(err)
		}
		if v, err := s.Read(ctx); err != nil || v != 41 {
			t.Fatalf("%d %v", v, err)
		}
	})
	t.Run("ReadOnly", func(t *testing.T) {
		record(t, "Logix read-only tag: refused before and by the server", dir, name, "enip answers 0x0F; what a controller answers is not in 1756-PM020H")
		b, err := logix.Bind[int32](ctx, c, "Recipe", unchecked)
		if err != nil {
			t.Fatal(err)
		}
		if err := b.Write(ctx, 99); !errors.Is(err, logix.ErrAccess) {
			t.Errorf("%v", err)
		}
		v, err := logix.Ints(cip.TypeDINT, 99)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Write(ctx, "Recipe", v); logix.OutcomeOf(err) != logix.OutcomeRefused {
			t.Errorf("%v", err)
		}
		if x, err := b.Read(ctx); err != nil || x != 12 {
			t.Errorf("%d %v", x, err)
		}
	})
}
