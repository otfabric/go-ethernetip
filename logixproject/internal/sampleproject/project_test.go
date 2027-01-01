// SPDX-License-Identifier: MIT

package sampleproject

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/client"
	"github.com/otfabric/go-ethernetip/internal/testenv"
	"github.com/otfabric/go-ethernetip/logix"
	"github.com/otfabric/go-ethernetip/server"
)

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// controller serves tags of the project. The offsets are of this test: the
// project has none, and the generated code neither.
func controller(t testing.TB) (*logix.TagServer, *logix.Client, context.Context) {
	t.Helper()
	ts := logix.NewTagServer()
	a := func(name string, typ cip.DataType, n, dims, off int) logix.Member {
		return logix.Member{Name: name, Type: logix.NewAtomicType(typ, dims, 0), Info: uint16(n), Offset: uint32(off)}
	}
	must(t, ts.AddTemplate(logix.Template{ID: 0x200, Name: "Limits", Handle: 0x2000, Size: 8, Members: []logix.Member{a("Low", cip.TypeREAL, 0, 0, 0), a("High", cip.TypeREAL, 0, 0, 4)}}))
	must(t, ts.AddTemplate(logix.Template{ID: 0x201, Name: "Recipe", Handle: 0x2010, Size: 32, Members: []logix.Member{
		a("Count", cip.TypeDINT, 0, 0, 0), a("ZZZZZZZZZZRecipe1", cip.TypeSINT, 0, 0, 4), a("Heat", cip.TypeBOOL, 0, 0, 4), a("Stir", cip.TypeBOOL, 1, 0, 4),
		a("Steps", cip.TypeINT, 4, 1, 8), {Name: "Range", Type: logix.NewStructType(0x200, 1), Info: 2, Offset: 16},
	}}))
	must(t, ts.AddTemplate(logix.Template{ID: 0x202, Name: "Status", Handle: 0x2020, Size: 8, Members: []logix.Member{a("Actual", cip.TypeREAL, 0, 0, 0), a("Reset", cip.TypeDINT, 0, 0, 4)}}))
	must(t, ts.AddStructTag(TagRecipes, 0x201, 2))
	must(t, ts.AddStructTag(TagState, 0x202))
	must(t, ts.AddStructTag(TagLabel, logix.StringTemplate().ID))
	must(t, ts.AddTag(TagFlags, cip.TypeBOOL, 64))
	must(t, ts.AddTag(TagBatchNumber, cip.TypeDINT))
	must(t, ts.AddTag(TagMaxSpeed, cip.TypeDINT))
	must(t, ts.AddTag(TagSetpoint, cip.TypeDINT)) // a REAL in the project
	must(t, ts.AddTag(TagLineSpeed, cip.TypeDINT))
	must(t, ts.AddTag(TagMain_Step, cip.TypeDINT))
	must(t, ts.SetAccess(TagMain_Step, logix.AccessReadOnly)) // Read/Write in the project
	srv, err := server.New(server.WithIOAddress("127.0.0.1:0"))
	must(t, err)
	ts.Attach(srv)
	must(t, srv.Listen("127.0.0.1:0"))
	done := make(chan struct{})
	go func() { _ = srv.Serve(); close(done) }()
	t.Cleanup(func() { _ = srv.Close(); <-done })
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	c, err := client.Dial(ctx, srv.Addr().String())
	must(t, err)
	t.Cleanup(func() { _ = c.Close() })
	return ts, testenv.Must(logix.New(c)), ctx
}

func roundTrip[T any](t *testing.T, ctx context.Context, b *logix.Binding[T], err error, v T) {
	t.Helper()
	must(t, err)
	must(t, b.Write(ctx, v))
	if got, err := b.Read(ctx); err != nil || !reflect.DeepEqual(got, v) {
		t.Errorf("%s: %v, %v, want %v", b.Tag(), got, err, v)
	}
}

func TestGeneratedBindings(t *testing.T) {
	_, c, ctx := controller(t)
	line, err := BindLineSpeed(ctx, c)
	roundTrip(t, ctx, line, err, 1200)
	label, err := BindLabel(ctx, c)
	roundTrip(t, ctx, label, err, "line 1")
	flags, err := BindFlags(ctx, c)
	roundTrip(t, ctx, flags, err, [64]bool{3: true, 40: true})
	recipes, err := BindRecipes(ctx, c)
	roundTrip(t, ctx, recipes, err, [2]Recipe{
		{Count: 3, Stir: true, Steps: [4]int16{1, 2, 3, 4}, Range: [2]Limits{{Low: 1, High: 2.5}, {Low: -1}}}, {Heat: true},
	})

	// What is written by name is read in the generated type.
	actual, err := logix.Bind[float32](ctx, c, "State.Actual")
	roundTrip(t, ctx, actual, err, 7.5)
	state, err := BindState(ctx, c)
	must(t, err)
	if v, err := state.Read(ctx); err != nil || v != (Status{Actual: 7.5}) {
		t.Errorf("%+v, %v", v, err)
	}
}

// The stricter of the project and the controller counts.
func TestGeneratedAccess(t *testing.T) {
	_, c, ctx := controller(t)
	step, err := BindMain_Step(ctx, c)
	must(t, err)
	if err := step.Write(ctx, 1); !errors.Is(err, logix.ErrAccess) || logix.OutcomeOf(err) != logix.OutcomeNotSent {
		t.Errorf("a tag that only the controller has as Read Only: %v", err)
	}
	if _, err := BindSetpoint(ctx, c); !errors.Is(err, logix.ErrMismatch) {
		t.Errorf("another type in the controller: %v", err)
	}
	if _, err := BindMain_LineSpeed(ctx, c); err == nil {
		t.Error("a tag that the controller does not list is bound")
	}
	// A constant, an alias, and a structure with a member that is Read Only:
	// the controller lists them as Read/Write, and there is no way to write.
	state, err := BindState(ctx, c)
	must(t, err)
	alias, err := BindBatchNumber(ctx, c)
	must(t, err)
	constant, err := BindMaxSpeed(ctx, c)
	must(t, err)
	for name, b := range map[string]any{TagState: state, TagBatchNumber: alias, TagMaxSpeed: constant} {
		for _, m := range []string{"Write", "WriteMembers"} {
			if _, ok := reflect.TypeOf(b).MethodByName(m); ok {
				t.Errorf("%s has the method %s", name, m)
			}
		}
	}
}

func TestGeneratedNoticesChange(t *testing.T) {
	ts, c, ctx := controller(t)
	b, err := BindLineSpeed(ctx, c)
	must(t, err)
	must(t, ts.AddTag("New", cip.TypeDINT))
	if err := b.Write(ctx, 1); !errors.Is(err, logix.ErrChanged) || logix.OutcomeOf(err) != logix.OutcomeNotSent {
		t.Errorf("a write after a change: %v", err)
	}
}
