// SPDX-License-Identifier: MIT

package logixsim

import (
	"context"
	"errors"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/client"
	"github.com/otfabric/go-ethernetip/internal/testenv"
	"github.com/otfabric/go-ethernetip/l5x"
	"github.com/otfabric/go-ethernetip/logix"
	"github.com/otfabric/go-ethernetip/logixproject"
	"github.com/otfabric/go-ethernetip/server"
)

const demoFile = "../testdata/l5x/otfabric_demo_controller.L5X"

func file(t testing.TB, path string) *l5x.Project {
	t.Helper()
	f, err := os.Open(path)
	must(t, err)
	defer func() { _ = f.Close() }()
	p, err := l5x.Parse(f)
	must(t, err)
	return p
}

func simulate(t testing.TB, p *l5x.Project) *Controller {
	t.Helper()
	c, err := New(p)
	must(t, err)
	return c
}

// dial serves the controller on this computer and returns a client of it.
func dial(t testing.TB, c *Controller) (context.Context, *client.Client) {
	t.Helper()
	srv, err := server.New(server.WithIOAddress("127.0.0.1:0"), server.WithIdentity(c.Identity()))
	must(t, err)
	c.Attach(srv)
	must(t, srv.Listen("127.0.0.1:0"))
	done := make(chan struct{})
	go func() { _ = srv.Serve(); close(done) }()
	t.Cleanup(func() { _ = srv.Close(); <-done })
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	cl, err := client.Dial(ctx, srv.Addr().String())
	must(t, err)
	t.Cleanup(func() { _ = cl.Close() })
	return ctx, cl
}

func dint(v int32) logix.Value {
	return logix.Value{Type: cip.TypeDINT, Count: 1, Data: cip.AppendUint32(nil, uint32(v))}
}

func readDINT(ctx context.Context, c *logix.Client, tag string) (int64, error) {
	v, err := c.Read(ctx, tag, 1)
	if err != nil {
		return 0, err
	}
	return v.Int(0)
}

func writeDINT(ctx context.Context, c *logix.Client, tag string, v int32) error {
	return c.Write(ctx, tag, dint(v))
}

type limits struct{ Low, High float32 }

type motor struct {
	Speed            int32
	Running, Faulted bool
	Current          float32
	Hours            [4]int16
	Limit            limits
	Name             string
}

// The demo project as a controller, by the client: all its tags, types, access
// and values.
func TestDemo(t *testing.T) {
	p := file(t, demoFile)
	c := simulate(t, p)
	r := c.Report()
	if r.Source != p.Source || !r.Complete || len(r.Layouts) != 2 {
		t.Errorf("%+v", r)
	}
	for _, f := range r.Findings {
		if f.LeftOut {
			t.Errorf("left out: %+v", f)
		}
	}
	ctx, cl := dial(t, c)
	id, err := cl.Identity(ctx)
	if err != nil || id.ProductName != "Simulated Logix controller" || id.VendorID == 1 {
		t.Errorf("%+v, %v", id, err)
	}
	lc := testenv.Must(logix.New(cl, logix.WithExternalAccess()))
	report, err := logixproject.CompareController(ctx, lc, p)
	must(t, err)
	for _, d := range report.Declarations {
		if d.Outcome == logixproject.Incompatible {
			t.Errorf("%s: %+v", d.Name, d.Reasons)
		}
	}
	if len(report.Additional) != 0 {
		t.Errorf("additional %+v", report.Additional)
	}

	pump, err := logix.Bind[motor](ctx, lc, "Pump", logix.ByMember())
	must(t, err)
	want := motor{Speed: 1450, Running: true, Current: 3.5, Hours: [4]int16{1, 2, 3, 4}, Limit: limits{High: 1500}, Name: "Pump1"}
	if v, err := pump.Read(ctx); err != nil || v != want {
		t.Errorf("Pump %+v, %v", v, err)
	}
	fans, err := logix.Bind[[2]motor](ctx, lc, "Fans", logix.ByMember())
	must(t, err)
	if v, err := fans.Read(ctx); err != nil || v[0].Name != "FanA" || v[0].Speed != 900 || v[0].Hours != [4]int16{5, 6, 7, 8} || !v[1].Faulted || v[1].Name != "FanB" || v[1].Limit.Low != 100 {
		t.Errorf("Fans %+v, %v", v, err)
	}
	totals, err := logix.Bind[[3]int32](ctx, lc, "Totals")
	must(t, err)
	if v, err := totals.Read(ctx); err != nil || v != [3]int32{10, 20, 30} {
		t.Errorf("Totals %v, %v", v, err)
	}
	// An alias is the storage of its target, with the least access.
	must(t, c.Tags().Set("PumpSpeed", dint(7)))
	if v, err := readDINT(ctx, lc, "Pump.Speed"); err != nil || v != 7 {
		t.Errorf("Pump.Speed %d, %v", v, err)
	}
}

func boolean(v byte) logix.Value {
	return logix.Value{Type: cip.TypeBOOL, Count: 1, Data: []byte{v}}
}

// refused is a write that is right in all but the access.
type refused struct {
	tag    string
	value  logix.Value
	status cip.GeneralStatus
}

// open gives every tag and member of the controller read/write access and
// makes no tag a constant. Nothing else changes.
func open(t *testing.T, c *Controller) {
	t.Helper()
	for _, name := range c.Report().Served {
		must(t, c.Tags().SetAccess(name, logix.AccessReadWrite))
		must(t, c.Tags().SetConstant(name, false))
	}
	for _, l := range c.Report().Layouts {
		all := map[string]logix.ExternalAccess{}
		for _, m := range l.Template.Members {
			all[m.Name] = logix.AccessReadWrite
		}
		must(t, c.Tags().SetAllMemberAccess(l.Template.ID, all))
	}
}

// checkRefused writes what the project does not allow: each write is refused
// with its status and changes no tag. That it is the access, and not the name, the type
// or the count, shows a second controller of the project: with its access
// opened, it takes the same writes.
func checkRefused(t *testing.T, p *l5x.Project, writes []refused) {
	t.Helper()
	c := simulate(t, p)
	ctx, cl := dial(t, c)
	lc := testenv.Must(logix.New(cl))
	values := func() map[string]string {
		all := map[string]string{}
		for _, name := range c.Report().Served {
			v, err := c.Tags().Get(name)
			must(t, err)
			all[name] = string(v.Data)
		}
		return all
	}
	before := values()
	for _, w := range writes {
		var e *ethernetip.CIPError
		if err := lc.Write(ctx, w.tag, w.value); !errors.As(err, &e) || e.Status != w.status {
			t.Errorf("%s: %v, want status %v", w.tag, err, w.status)
		}
	}
	if !maps.Equal(values(), before) {
		t.Error("a refused write changed a value")
	}
	other := simulate(t, p)
	open(t, other)
	_, cl = dial(t, other)
	lc = testenv.Must(logix.New(cl))
	for _, w := range writes {
		if err := lc.Write(ctx, w.tag, w.value); err != nil {
			t.Errorf("%s, with the access open: %v", w.tag, err)
		}
	}
}

func TestAccess(t *testing.T) {
	const denied, absent = cip.StatusPrivilegeViolation, cip.StatusPathDestinationUnknown
	p := file(t, demoFile)
	pump, err := simulate(t, p).Tags().Get("Pump")
	must(t, err)
	checkRefused(t, p, []refused{
		{"Produced", dint(1), denied},            // Read Only
		{"MaxSpeed", dint(1), denied},            // a constant
		{"FirstTotal", dint(1), denied},          // an alias that is Read Only
		{"Program:Main.Speed", dint(1), denied},  // the same in a program
		{"Pump.Faulted", boolean(1), denied},     // a member, one bit of a host
		{"Fans[1].Faulted", boolean(0), denied},  // in an array
		{"PumpFaulted", boolean(1), denied},      // an alias of the member
		{"Pump", pump, denied},                   // the whole, with such a member
		{"Secret", dint(1), absent},              // None
		{"Program:Main.Hidden", dint(1), absent}, // None in a program
	})

	ctx, cl := dial(t, simulate(t, p))
	lc := testenv.Must(logix.New(cl))
	for _, name := range []string{"Secret", "Program:Main.Hidden"} {
		var e *ethernetip.CIPError
		if _, err := lc.Read(ctx, name, 1); !errors.As(err, &e) || e.Status != absent {
			t.Errorf("%s was read, %v", name, err)
		}
	}
	// The host of the bits has no name for a client, which would change them all.
	host := logix.Value{Type: cip.TypeSINT, Count: 1, Data: []byte{2}}
	var e *ethernetip.CIPError
	if err := lc.Write(ctx, "Pump.ZZZZZZZZZZMotor1", host); !errors.As(err, &e) || e.Status != absent {
		t.Errorf("the host of Read Only bits: %v", err)
	}
	// What the project allows, next to what it does not.
	for name, v := range map[string]logix.Value{"LineSpeed": dint(5), "Pump.Speed": dint(5), "Pump.Running": boolean(0), "Fans[1].Running": boolean(1)} {
		if err := lc.Write(ctx, name, v); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if v, err := lc.Read(ctx, "Fans[1].Faulted", 1); err != nil || v.Data[0] == 0 {
		t.Errorf("Fans[1].Faulted changed with its neighbour: %v, %v", v, err)
	}
}

func codesOf(r Report) string {
	var s []string
	for _, f := range r.Findings {
		left := ""
		if f.LeftOut {
			left = " left out"
		}
		s = append(s, f.Kind.String()+" "+f.Name+" "+f.Code+left)
	}
	return strings.Join(s, "\n")
}

func tag(name, typ, more, value string) string {
	return `<Tag Name="` + name + `" TagType="Base" DataType="` + typ + `" ` + more + `>` + value + "</Tag>\n"
}

func alias(name, to string) string {
	return `<Tag Name="` + name + `" TagType="Alias" AliasFor="` + to + `" ` + rw + "/>\n"
}

func decorated(s string) string { return `<Data Format="Decorated">` + s + `</Data>` }

// What the simulated controller does not have, or has in another way, is
// listed with its reason, and nothing else is.
func TestFindings(t *testing.T) {
	const open = `Constant="false" ` + rw
	value := decorated(`<DataValue DataType="DINT" Value="5"/>`)
	p := project(t, `<DataTypes>`+typeOf("Wide", "X LINT")+
		`<DataType Name="Shy" Family="NoFamily" Class="User"><Members><Member Name="A" DataType="DINT"/><Member Name="B" DataType="DINT" `+rw+`/></Members></DataType></DataTypes><Tags>`+
		tag("Good", "DINT", open, value)+
		tag("W", "Wide", open, "")+
		tag("Ctl", "CONTROL", open, "")+
		tag("When", "LDT", open, "")+
		tag("Bits", "BOOL", open+` Dimensions="8"`, "")+
		tag("Long", "SINT", open+` Dimensions="65536"`, "")+
		tag("Huge", "DINT", open+` Dimensions="8000 8000"`, "")+
		tag("NoValue", "DINT", open, "")+
		tag("Raw", "DINT", open, `<Data Format="L5K">5</Data>`)+
		tag("NoAccess", "DINT", `Constant="false"`, value)+
		tag("MayBeConstant", "DINT", rw, value)+
		tag("S", "Shy", open, "")+
		alias("AliasOfLeft", "W")+
		alias("AliasOfNothing", "Absent")+
		alias("AliasOfConstant", "MayBeConstant")+
		tag("Safe", "DINT", `Class="Safety"`, "")+
		`</Tags><Programs><Program Name="Main"><Tags>`+
		tag("In", "DINT", open+` Usage="InOut"`, "")+
		tag("Local", "DINT", open, value)+
		`</Tags></Program></Programs>`)
	c := simulate(t, p)
	want := `type Wide no-layout left out
type Shy.A access
tag W no-layout left out
tag Ctl no-layout left out
tag When type left out
tag Bits dimensions left out
tag Long dimensions left out
tag Huge size left out
tag NoValue value
tag Raw value
tag NoAccess access
tag MayBeConstant constant
tag S value
tag AliasOfLeft alias left out
tag AliasOfNothing alias left out
tag AliasOfConstant constant
tag Program:Main.In no-storage left out
tag Safe excluded left out`
	r := c.Report()
	if got := codesOf(r); got != want {
		t.Errorf("findings:\n%s\nwant:\n%s", got, want)
	}
	if want := []string{"Good", "NoValue", "Raw", "NoAccess", "MayBeConstant", "S", "AliasOfConstant", "Program:Main.Local"}; !slices.Equal(r.Served, want) {
		t.Errorf("served %v", r.Served)
	}
	codes := FindingCodes()
	if !slices.IsSorted(codes) || len(codes) != 11 {
		t.Errorf("codes %v", codes)
	}
	for _, f := range r.Findings {
		if !slices.Contains(codes, f.Code) || f.Msg == "" || f.Line == 0 {
			t.Errorf("%+v", f)
		}
	}
	// What the file leaves open permits nothing.
	ctx, cl := dial(t, c)
	lc := testenv.Must(logix.New(cl))
	if _, err := readDINT(ctx, lc, "NoAccess"); err == nil {
		t.Error("NoAccess was read")
	}
	if _, err := readDINT(ctx, lc, "S.A"); err == nil {
		t.Error("S.A was read")
	}
	if v, err := readDINT(ctx, lc, "MayBeConstant"); err != nil || v != 5 {
		t.Errorf("MayBeConstant %d, %v", v, err)
	}
	checkRefused(t, p, []refused{
		{"NoAccess", dint(1), cip.StatusPathDestinationUnknown},
		{"MayBeConstant", dint(1), cip.StatusPrivilegeViolation},
		{"AliasOfConstant", dint(1), cip.StatusPrivilegeViolation},
		{"S.A", dint(1), cip.StatusPrivilegeViolation},
	})
	if err := writeDINT(ctx, lc, "S.B", 1); err != nil {
		t.Error(err)
	}
}

func TestExcludedProgram(t *testing.T) {
	c := simulate(t, project(t, `<Programs><Program Name="Guard" Class="Safety"><Tags>`+tag("X", "DINT", rw, "")+`</Tags></Program></Programs>`))
	if got := codesOf(c.Report()); got != "program Program:Guard excluded left out" {
		t.Error(got)
	}
}

// The memory of all tags together has a limit.
func TestSizeOfAll(t *testing.T) {
	var s strings.Builder
	for _, n := range []string{"A", "B", "C", "D", "E"} {
		s.WriteString(tag(n, "DINT", rw+` Constant="false" Dimensions="64 65535"`, ""))
	}
	r := simulate(t, project(t, `<Tags>`+s.String()+`</Tags>`)).Report()
	if want := []string{"A", "B", "C", "D"}; !slices.Equal(r.Served, want) || r.Findings[len(r.Findings)-1].Code != CodeSize {
		t.Errorf("%v, %+v", r.Served, r.Findings)
	}
}

func TestNewWithoutProject(t *testing.T) {
	if _, err := New(nil); !errors.Is(err, ethernetip.ErrInvalidOption) {
		t.Error(err)
	}
}

// Values of every kind, and one that is known in part: what is known is
// served, and the finding says that something is not.
func TestStartValues(t *testing.T) {
	const open = `Constant="false" ` + rw
	one := func(typ, v string) string { return decorated(`<DataValue DataType="` + typ + `" Value="` + v + `"/>`) }
	c := simulate(t, project(t, `<DataTypes>`+typeOf("Pair", "ZZZZZZZZZZPair0 SINT hidden", "On BIT ZZZZZZZZZZPair0 5", "Flags BOOL[32]", "Tiny SINT[2]", "N DINT")+
		`<DataType Name="Short" Family="StringFamily" Class="User"><Members><Member Name="LEN" DataType="DINT" `+rw+`/><Member Name="DATA" DataType="SINT" Dimension="4" `+rw+`/></Members></DataType></DataTypes><Tags>`+
		tag("B", "BOOL", open, one("BOOL", "1"))+
		tag("S", "SINT", open, one("SINT", "-2"))+
		tag("U", "UDINT", open, one("UDINT", "4000000000"))+
		tag("L", "LINT", open, one("LINT", "-9000000000"))+
		tag("R", "REAL", open, one("REAL", "2.1"))+
		tag("D", "LREAL", open, one("LREAL", "2.1"))+
		tag("Bits", "BOOL", open+` Dimensions="64"`, decorated(`<Array DataType="BOOL" Dimensions="64"><Element Index="[33]" Value="1"/></Array>`))+
		alias("Bit33", "Bits[33]")+
		alias("Word", "L")+
		tag("P", "Pair", open, decorated(`<Structure DataType="Pair"><DataValueMember Name="On" DataType="BOOL" Value="1"/><ArrayMember Name="Flags" DataType="BOOL" Dimensions="32"><Element Index="[9]" Value="1"/></ArrayMember><DataValueMember Name="N" DataType="DINT" Value="6"/></Structure>`))+
		tag("Str", "Short", open, `<Data Format="String" Length="3">'abc'</Data>`)+
		`</Tags>`))
	for name, want := range map[string][]byte{
		"B": {1}, "S": {0xFE}, "U": {0, 0x28, 0x6B, 0xEE}, "L": {0, 0xE6, 0x8E, 0xE7, 0xFD, 0xFF, 0xFF, 0xFF}, "R": {0x66, 0x66, 6, 0x40},
		"D": {0xCD, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0, 0x40}, "Bits": {0, 0, 0, 0, 2, 0, 0, 0}, "Bit33": {1},
		"P": {0x20, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 6, 0, 0, 0}, "Str": {3, 0, 0, 0, 'a', 'b', 'c', 0},
	} {
		if v, err := c.Tags().Get(name); err != nil || !slices.Equal(v.Data, want) {
			t.Errorf("%s: % x, %v, want % x", name, v.Data, err, want)
		}
	}
	if got := codesOf(c.Report()); got != "tag Bits value\ntag P value" {
		t.Errorf("findings:\n%s", got)
	}
}

// The members of a predefined type are not in the file. What does not agree with
// the recorded template is not written, and said.
func TestPredefinedValues(t *testing.T) {
	timer := func(name, members string) string {
		return tag(name, "TIMER", `Constant="false" `+rw, decorated(`<Structure DataType="TIMER">`+members+`</Structure>`))
	}
	member := func(name, typ, v string) string {
		return `<DataValueMember Name="` + name + `" DataType="` + typ + `" Value="` + v + `"/>`
	}
	c := simulate(t, project(t, `<Tags>`+
		timer("Good", member("PRE", "DINT", "10")+member("DN", "BOOL", "1"))+
		timer("Kind", member("PRE", "REAL", "1.5")+member("ACC", "DINT", "3"))+
		timer("Size", member("PRE", "INT", "5"))+
		timer("Bit", member("EN", "DINT", "1"))+
		timer("Name", member("Nope", "DINT", "1"))+
		timer("Array", `<ArrayMember Name="PRE" DataType="DINT" Dimensions="1"><Element Index="[0]" Value="1"/></ArrayMember>`)+`</Tags>`))
	msgs := map[string]string{}
	for _, f := range c.Report().Findings {
		msgs[f.Name] = f.Msg
	}
	for name, want := range map[string]struct {
		data []byte
		msg  string
	}{
		"Good":  {[]byte{0, 0, 0, 0x20, 10, 0, 0, 0, 0, 0, 0, 0}, "members may be missing"},
		"Kind":  {[]byte{0, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0}, "a value of the type REAL where a DINT is"},
		"Size":  {make([]byte, 12), "a value of the type INT where a DINT is"},
		"Bit":   {make([]byte, 12), "no BOOL where one is declared"},
		"Name":  {make([]byte, 12), "TIMER has no member Nope"},
		"Array": {make([]byte, 12), "it does not fit"},
	} {
		if v, err := c.Tags().Get(name); err != nil || !slices.Equal(v.Data, want.data) || !strings.Contains(msgs[name], want.msg) {
			t.Errorf("%s: % x, %v, %q", name, v.Data, err, msgs[name])
		}
	}
}

// A name that is no Logix name is listed.
func TestNames(t *testing.T) {
	c := simulate(t, project(t, `<Tags>`+tag("0", "DINT", rw, "")+alias("A", "0")+`</Tags>`))
	if got := codesOf(c.Report()); got != "tag 0 name left out\ntag A alias left out" {
		t.Error(got)
	}
}

// The committed exports of Studio 5000 and the sample project are simulated;
// what is left out has a reason.
func TestExports(t *testing.T) {
	for _, path := range []string{"../testdata/l5x/acd_controller_v34.L5X", "../testdata/l5x/gologix_program_v35.L5X", "../testdata/l5x/ra_logix_cicd_controller_v36.L5X", "../logixproject/testdata/sample_project.L5X"} {
		p := file(t, path)
		r := simulate(t, p).Report()
		tags, left := len(p.Tags), 0
		for _, g := range p.Programs {
			tags += len(g.Tags)
		}
		for _, f := range r.Findings {
			if f.LeftOut && f.Kind == FoundTag && f.Code != CodeExcluded {
				left++
			}
		}
		if len(r.Served)+left != tags || len(r.Served) == 0 {
			t.Errorf("%s: %d tags, %d served, %d left out", path, tags, len(r.Served), left)
		}
		t.Logf("%s: %d tags, %d served\n%s", path, tags, len(r.Served), codesOf(r))
	}
}
