// SPDX-License-Identifier: MIT

package logixsim

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/client"
	"github.com/otfabric/go-ethernetip/internal/testenv"
	"github.com/otfabric/go-ethernetip/logix"
	"github.com/otfabric/go-ethernetip/server"
)

// Every access of a target with every access of an alias of it, and of an
// alias of that alias: a client may do with an alias what both allow, never
// more. What the file does not say allows nothing, and a tag is written only
// where the file says that it is no constant.
func TestAliasNeverWidens(t *testing.T) {
	accesses := []struct {
		attr        string
		read, write bool
	}{
		{`ExternalAccess="Read/Write"`, true, true},
		{`ExternalAccess="Read Only"`, true, false},
		{`ExternalAccess="None"`, false, false},
		{``, false, false},
		{`ExternalAccess="Sometimes"`, false, false},
	}
	constants := []struct {
		attr  string
		write bool
	}{{`Constant="false"`, true}, {`Constant="true"`, false}, {``, false}}
	value := decorated(`<DataValue DataType="DINT" Value="5"/>`)
	aliasTag := func(name, to, more string) string {
		return `<Tag Name="` + name + `" TagType="Alias" AliasFor="` + to + `" ` + more + "/>\n"
	}
	type name struct {
		tag         string
		read, write bool
	}
	var tags strings.Builder
	var names []name
	for i, a := range accesses {
		for j, c := range constants {
			base := fmt.Sprintf("T%d%d", i, j)
			tags.WriteString(tag(base, "DINT", a.attr+" "+c.attr, value))
			names = append(names, name{base, a.read, a.write && c.write})
			for k, x := range accesses {
				n := name{fmt.Sprintf("A%d%d%d", i, j, k), a.read && x.read, a.write && c.write && x.write}
				tags.WriteString(aliasTag(n.tag, base, x.attr))
				// The second alias is open: it gives back nothing that
				// the first one took.
				second := "S" + n.tag
				tags.WriteString(aliasTag(second, n.tag, rw))
				names = append(names, n, name{second, n.read, n.write})
			}
		}
	}
	c := simulate(t, project(t, `<Tags>`+tags.String()+`</Tags>`))
	if n := len(c.Report().Served); n != len(names) {
		t.Fatalf("%d tags served, want %d", n, len(names))
	}
	ctx, cl := dial(t, c)
	lc := testenv.Must(logix.New(cl))
	for _, n := range names {
		if v, err := readDINT(ctx, lc, n.tag); (err == nil) != n.read || n.read && v != 5 {
			t.Errorf("%s was read as %d, %v; want that it may be read: %v", n.tag, v, err, n.read)
		}
		if err := writeDINT(ctx, lc, n.tag, 5); (err == nil) != n.write {
			t.Errorf("%s was written: %v; want that it may be written: %v", n.tag, err, n.write)
		}
	}
}

// The access that the file writes for a tag with a usage without a known
// meaning establishes nothing.
func TestAccessOfAnUnknownUsage(t *testing.T) {
	const open = `Constant="false" ` + rw
	value := decorated(`<DataValue DataType="DINT" Value="5"/>`)
	c := simulate(t, project(t, `<Programs><Program Name="Main"><Tags>`+
		tag("Known", "DINT", open+` Usage="Local"`, value)+
		tag("Unknown", "DINT", open+` Usage="Sideways"`, value)+
		`</Tags></Program></Programs>`))
	ctx, cl := dial(t, c)
	lc := testenv.Must(logix.New(cl))
	if v, err := readDINT(ctx, lc, "Program:Main.Known"); err != nil || v != 5 {
		t.Errorf("Known: %d, %v", v, err)
	}
	if v, err := readDINT(ctx, lc, "Program:Main.Unknown"); err == nil {
		t.Errorf("Unknown was read as %d", v)
	}
	if err := writeDINT(ctx, lc, "Program:Main.Unknown", 1); err == nil {
		t.Error("Unknown was written")
	}
}

// A tag of 16 MiB is served, and one element more is left out; so are 64 MiB
// for all tags, and one tag more.
func TestSizesAtTheLimit(t *testing.T) {
	const open = `Constant="false" ` + rw
	full := tag("Full", "DINT", open+` Dimensions="128 32768"`, "")
	over := tag("Over", "SINT", open+` Dimensions="257 65281"`, "") // 16 MiB and 1 octet
	r := simulate(t, project(t, `<Tags>`+full+over+`</Tags>`)).Report()
	if !slices.Equal(r.Served, []string{"Full"}) || codesOf(r) != "tag Full value\ntag Over size left out" {
		t.Errorf("served %v, findings\n%s", r.Served, codesOf(r))
	}

	var all strings.Builder
	want := []string{"A", "B", "C", "D"}
	for _, n := range want {
		all.WriteString(tag(n, "DINT", open+` Dimensions="128 32768"`, ""))
	}
	r = simulate(t, project(t, `<Tags>`+all.String()+tag("E", "BOOL", open, "")+`</Tags>`)).Report()
	if last := r.Findings[len(r.Findings)-1]; !slices.Equal(r.Served, want) || last.Name != "E" || last.Code != CodeSize || !last.LeftOut {
		t.Errorf("served %v, last finding %+v", r.Served, last)
	}
}

// A server that closes does not wait for a fault: the request that waits in
// it ends at once. One that waited before its write writes nothing.
func TestCloseEndsAFault(t *testing.T) {
	for _, kind := range []FaultKind{FaultDelay, FaultLateAnswer} {
		t.Run(kind.String(), func(t *testing.T) {
			c := simulate(t, file(t, demoFile))
			before := valueOf(t, c, "LineSpeed")
			srv, err := server.New(server.WithIOAddress("127.0.0.1:0"), server.WithCloseTimeout(30*time.Second))
			must(t, err)
			c.Attach(srv)
			must(t, srv.Listen("127.0.0.1:0"))
			served := make(chan error, 1)
			go func() { served <- srv.Serve() }()
			i := inject(t, c, Fault{Kind: kind, Delay: time.Hour})
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			cl, err := client.Dial(ctx, srv.Addr().String())
			must(t, err)
			defer func() { _ = cl.Close() }()
			wrote := make(chan error, 1)
			go func() { wrote <- writeDINT(ctx, testenv.Must(logix.New(cl)), "LineSpeed", 4321) }()
			for i.Hits() == 0 {
				if ctx.Err() != nil {
					t.Fatal("the request did not reach the fault")
				}
				time.Sleep(time.Millisecond)
			}
			began := time.Now()
			if err := srv.Close(); err != nil {
				t.Error(err)
			}
			if d := time.Since(began); d > 15*time.Second || srv.Abandoned() != 0 {
				t.Errorf("Close took %v and abandoned %d", d, srv.Abandoned())
			}
			if err := <-served; !errors.Is(err, ethernetip.ErrClosed) {
				t.Errorf("Serve = %v", err)
			}
			// The client learns what was done, or that it does not know.
			err, got := <-wrote, valueOf(t, c, "LineSpeed")
			if kind == FaultDelay && got != before {
				t.Errorf("written after the server closed: %d", got)
			}
			if err == nil && got != 4321 || logix.OutcomeOf(err) == logix.OutcomeRefused && got != before {
				t.Errorf("the client says %v, the tag is %d", err, got)
			}
		})
	}
}

// An alias of the hidden host of BOOL members is no way to write them all.
func TestHiddenTargetIsLeftOut(t *testing.T) {
	c := simulate(t, project(t, `<DataTypes>`+typeOf("Pair", "ZZZZZZZZZZPair0 SINT hidden", "On BIT ZZZZZZZZZZPair0 5")+`</DataTypes><Tags>`+
		tag("P", "Pair", `Constant="false" `+rw, "")+alias("ToMember", "P.On")+alias("ToHost", "P.ZZZZZZZZZZPair0")+`</Tags>`))
	if got := c.Report().Served; !slices.Equal(got, []string{"P", "ToMember"}) {
		t.Errorf("served %v\n%s", got, codesOf(c.Report()))
	}
	ctx, cl := dial(t, c)
	var e *ethernetip.CIPError
	if _, err := testenv.Must(logix.New(cl)).Read(ctx, "ToHost", 1); !errors.As(err, &e) || e.Status != cip.StatusPathDestinationUnknown {
		t.Errorf("ToHost: %v", err)
	}
}
