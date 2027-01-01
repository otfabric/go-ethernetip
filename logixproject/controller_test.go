// SPDX-License-Identifier: MIT

package logixproject

import (
	"bytes"
	"context"
	"errors"
	"reflect"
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
	"github.com/otfabric/go-ethernetip/server"
)

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func atom(name string, typ cip.DataType, n, off int) logix.Member {
	dims := 0
	if n > 0 && typ != cip.TypeBOOL {
		dims = 1
	}
	return logix.Member{Name: name, Type: logix.NewAtomicType(typ, dims, 0), Info: uint16(n), Offset: uint32(off)}
}

func nested(name string, id uint16, n, off int) logix.Member {
	return logix.Member{Name: name, Type: logix.NewStructType(id, min(n, 1)), Info: uint16(n), Offset: uint32(off)}
}

// The types of the demo project as a controller could have them. The offsets
// are of this test: the project has none.
func demoTemplates() []logix.Template {
	return []logix.Template{
		{ID: 0x200, Name: "Limits", Handle: 0x2000, Size: 8, Members: []logix.Member{atom("Low", cip.TypeREAL, 0, 0), atom("High", cip.TypeREAL, 0, 4)}},
		{ID: 0x201, Name: "Motor", Handle: 0x2010, Size: 116, Members: []logix.Member{
			atom("Speed", cip.TypeDINT, 0, 0), atom("ZZZZZZZZZZMotor1", cip.TypeSINT, 0, 4), atom("Running", cip.TypeBOOL, 0, 4), atom("Faulted", cip.TypeBOOL, 1, 4),
			atom("Current", cip.TypeREAL, 0, 8), atom("Hours", cip.TypeINT, 4, 12), nested("Limit", 0x200, 0, 20), nested("Name", logix.StringTemplate().ID, 0, 28),
		}},
	}
}

type demoTag struct {
	name     string
	typ      cip.DataType
	template uint16
	dims     []int
	access   logix.ExternalAccess
}

func demoTags() []demoTag {
	rw, ro, none := logix.AccessReadWrite, logix.AccessReadOnly, logix.AccessNone
	return []demoTag{
		{"LineSpeed", cip.TypeDINT, 0, nil, rw}, {"Setpoint", cip.TypeREAL, 0, nil, rw}, {"MaxSpeed", cip.TypeDINT, 0, nil, rw},
		{"Produced", cip.TypeDINT, 0, nil, ro}, {"Secret", cip.TypeDINT, 0, nil, none}, {"Totals", cip.TypeDINT, 0, []int{3}, rw},
		{"Pump", 0, 0x201, nil, rw}, {"Fans", 0, 0x201, []int{2}, rw}, {"Label", 0, logix.StringTemplate().ID, nil, rw},
		{"PumpSpeed", cip.TypeDINT, 0, nil, rw}, {"PumpFaulted", cip.TypeBOOL, 0, nil, rw}, {"FirstTotal", cip.TypeDINT, 0, nil, ro},
		{"Program:Main.LineSpeed", cip.TypeINT, 0, nil, rw}, {"Program:Main.Step", cip.TypeDINT, 0, nil, rw},
		{"Program:Main.Hidden", cip.TypeDINT, 0, nil, none}, {"Program:Main.Speed", cip.TypeDINT, 0, nil, ro},
	}
}

// serve returns a client connection to a controller with these tags.
func serve(t testing.TB, templates []logix.Template, tags []demoTag) (*logix.TagServer, *client.Client) {
	t.Helper()
	ts := logix.NewTagServer()
	for _, tm := range templates {
		must(t, ts.AddTemplate(tm))
	}
	for _, x := range tags {
		if x.template != 0 {
			must(t, ts.AddStructTag(x.name, x.template, x.dims...))
		} else {
			must(t, ts.AddTag(x.name, x.typ, x.dims...))
		}
		must(t, ts.SetAccess(x.name, x.access))
	}
	srv, err := server.New(server.WithIOAddress("127.0.0.1:0"))
	must(t, err)
	ts.Attach(srv)
	must(t, srv.Listen("127.0.0.1:0"))
	done := make(chan struct{})
	go func() { _ = srv.Serve(); close(done) }()
	t.Cleanup(func() { _ = srv.Close(); <-done })
	c, err := client.Dial(testContext(t), srv.Addr().String())
	must(t, err)
	t.Cleanup(func() { _ = c.Close() })
	return ts, c
}

func testContext(t testing.TB) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func compareWith(t testing.TB, d client.Doer, p *l5x.Project) *Report {
	t.Helper()
	r, err := CompareController(testContext(t), testenv.Must(logix.New(d, logix.WithExternalAccess())), p)
	must(t, err)
	return r
}

// What a type of an unknown class or family is cannot be accepted with the
// rest that a controller does not tell, and each has its own code.
func TestControllerUnknownClass(t *testing.T) {
	_, d := serve(t, demoTemplates(), demoTags())
	for _, tc := range []struct{ family, class, code, other, value, msg string }{
		{"NoFamily", "X&#10;Y", CodeClass, CodeFamily, "X\nY", `the class "X\nY" has no known meaning`},
		{"Odd", "User", CodeFamily, CodeClass, "Odd", `the family "Odd" has no known meaning`},
	} {
		p := parse(t, strings.ReplaceAll(readDemo(t), `<DataType Name="Limits" Family="NoFamily" Class="User">`, `<DataType Name="Limits" Family="`+tc.family+`" Class="`+tc.class+`">`))
		r := compareWith(t, d, p)
		limits, ok := r.Declaration(DeclaredType, "Limits")
		if !ok || !slices.ContainsFunc(limits.Reasons, func(x Reason) bool {
			return x.Outcome == Indeterminate && x.Code == tc.code && x.Required == tc.value && x.Msg == tc.msg
		}) || slices.ContainsFunc(limits.Reasons, func(x Reason) bool { return x.Code == tc.other }) {
			t.Errorf("%s: %+v", tc.code, limits)
		}
		if got := r.OutcomeAccepting(accept(append([]string{CodeMissing}, untold...)...)...); got != Indeterminate {
			t.Errorf("%s: accepted: %s", tc.code, got)
		}
	}
}

// untold are the codes of what no controller tells.
var untold = []string{CodeConstant, CodeMemberAccess, CodeAlias, CodeKind, CodeUsage}

// The reasons that the demo project has beside a controller that fits.
func demoReasons() []string {
	return []string{
		"type Limits indeterminate member-access", "type Motor indeterminate member-access",
		"tag LineSpeed indeterminate constant", "tag Setpoint indeterminate constant", "tag MaxSpeed indeterminate constant",
		"tag Produced indeterminate constant", "tag Secret indeterminate missing", "tag Totals indeterminate constant",
		"tag Pump indeterminate constant", "tag Fans indeterminate constant", "tag Label indeterminate constant",
		"tag PumpSpeed indeterminate alias-target", "tag PumpSpeed indeterminate constant",
		"tag PumpFaulted indeterminate alias-target", "tag PumpFaulted indeterminate constant",
		"tag FirstTotal indeterminate alias-target", "tag FirstTotal indeterminate constant",
		"tag Program:Main.LineSpeed indeterminate constant", "tag Program:Main.Step indeterminate constant",
		"tag Program:Main.Hidden indeterminate missing", "tag Program:Main.Speed indeterminate alias-target", "tag Program:Main.Speed indeterminate constant",
	}
}

// A controller that has all of it is not reported as compatible: it does not
// tell enough. It is for a caller who answers for the rest.
func TestCompareControllerThatFits(t *testing.T) {
	_, c := serve(t, demoTemplates(), demoTags())
	p := parse(t, readDemo(t))
	r := compareWith(t, c, p)
	if got := reasons(r); r.Outcome != Indeterminate || !reflect.DeepEqual(got, demoReasons()) || len(r.Additional) != 0 {
		t.Errorf("%s, additional %v\n%s", r.Outcome, r.Additional, strings.Join(got, "\n"))
	}
	if got := r.OutcomeAccepting(accept(untold...)...); got != Indeterminate { // Secret and Hidden
		t.Errorf("accepting what no controller tells: %s", got)
	}
	if got := r.OutcomeAccepting(accept(append([]string{CodeMissing}, untold...)...)...); got != Compatible {
		t.Errorf("accepting the hidden tags as well: %s", got)
	}
	if got := outcomeOf(t, r, DeclaredController, ""); got != Compatible {
		t.Errorf("the controller as a whole: %s", got)
	}
	if got := outcomeOf(t, r, DeclaredProgram, "Program:Main"); got != Compatible {
		t.Errorf("the program: %s", got)
	}
}

func TestCompareControllerDifferences(t *testing.T) {
	p := parse(t, readDemo(t))
	tag := func(name string, change func(*demoTag)) func([]logix.Template, []demoTag) ([]logix.Template, []demoTag) {
		return func(tm []logix.Template, tags []demoTag) ([]logix.Template, []demoTag) {
			i := slices.IndexFunc(tags, func(x demoTag) bool { return x.name == name })
			change(&tags[i])
			return tm, tags
		}
	}
	member := func(i int, change func(*logix.Member)) func([]logix.Template, []demoTag) ([]logix.Template, []demoTag) {
		return func(tm []logix.Template, tags []demoTag) ([]logix.Template, []demoTag) {
			change(&tm[1].Members[i])
			return tm, tags
		}
	}
	values := map[string]string{ // what the project requires | what the controller has
		"type":             "DINT | REAL",
		"alias type":       "DINT | INT",
		"structure":        "DINT | Limits",
		"no structure":     "Motor | DINT",
		"other structure":  "Motor | Limits",
		"no string":        "STRING | Limits",
		"dimensions":       "[3] | [4]",
		"no dimensions":    "[3] | []",
		"more dimensions":  "[3] | [3,1]",
		"access":           "Read/Write | Read Only",
		"tag gone":         "|",
		"member type":      "Current REAL | DINT",
		"member structure": "Limit Limits | DINT",
		"member name":      "Amps  | REAL; Current REAL |",
		"member size":      "Hours INT[4] | INT[3]",
		"member no array":  "Hours INT[4] | INT",
		"bit":              "Faulted BIT at bit 1 of ZZZZZZZZZZMotor1 | BIT at bit 2 of ZZZZZZZZZZMotor1",
		"bit of another":   "Faulted BIT at bit 1 of ZZZZZZZZZZMotor1 | BIT at bit 1 of another member",
		"inner type":       "High REAL | DINT",
	}
	for name, tc := range map[string]struct {
		change     func([]logix.Template, []demoTag) ([]logix.Template, []demoTag)
		want       []string
		additional []string
	}{
		"type":             {tag("LineSpeed", func(x *demoTag) { x.typ = cip.TypeREAL }), []string{"tag LineSpeed incompatible type"}, nil},
		"structure":        {tag("LineSpeed", func(x *demoTag) { x.template = 0x200 }), []string{"tag LineSpeed incompatible type"}, nil},
		"no structure":     {tag("Fans", func(x *demoTag) { x.template, x.typ = 0, cip.TypeDINT }), []string{"tag Fans incompatible type"}, nil},
		"other structure":  {tag("Fans", func(x *demoTag) { x.template = 0x200 }), []string{"tag Fans incompatible type"}, nil},
		"no string":        {tag("Label", func(x *demoTag) { x.template = 0x200 }), []string{"tag Label incompatible type"}, nil},
		"dimensions":       {tag("Totals", func(x *demoTag) { x.dims = []int{4} }), []string{"tag Totals incompatible dimensions"}, nil},
		"no dimensions":    {tag("Totals", func(x *demoTag) { x.dims = nil }), []string{"tag Totals incompatible dimensions"}, nil},
		"more dimensions":  {tag("Totals", func(x *demoTag) { x.dims = []int{3, 1} }), []string{"tag Totals incompatible dimensions"}, nil},
		"access":           {tag("LineSpeed", func(x *demoTag) { x.access = logix.AccessReadOnly }), []string{"tag LineSpeed incompatible access"}, nil},
		"more access":      {tag("Produced", func(x *demoTag) { x.access = logix.AccessReadWrite }), []string{"tag Produced incompatible access"}, nil},
		"hidden is listed": {tag("Secret", func(x *demoTag) { x.access = logix.AccessReadOnly }), []string{"tag Secret incompatible access", "tag Secret indeterminate constant"}, nil},
		"program tag gone": {tag("Program:Main.Step", func(x *demoTag) { x.name = "Program:Main.Stop" }), []string{"tag Program:Main.Step incompatible missing"}, []string{"tag Program:Main.Stop"}},
		"tag gone":         {tag("Setpoint", func(x *demoTag) { x.name = "Setpoint2" }), []string{"tag Setpoint incompatible missing"}, []string{"tag Setpoint2"}},
		"tag hidden":       {tag("Setpoint", func(x *demoTag) { x.access = logix.AccessNone }), []string{"tag Setpoint incompatible missing"}, nil},
		// What the list says about an alias is not documented: no difference is certain.
		"alias type":       {tag("PumpSpeed", func(x *demoTag) { x.typ = cip.TypeINT }), []string{"tag PumpSpeed indeterminate type"}, nil},
		"alias access":     {tag("PumpSpeed", func(x *demoTag) { x.access = logix.AccessReadOnly }), []string{"tag PumpSpeed indeterminate access"}, nil},
		"member type":      {member(4, func(m *logix.Member) { m.Type = logix.NewAtomicType(cip.TypeDINT, 0, 0) }), []string{"type Motor incompatible members"}, nil},
		"member structure": {member(6, func(m *logix.Member) { m.Type = logix.NewAtomicType(cip.TypeDINT, 0, 0) }), []string{"type Limits indeterminate type-not-seen", "type Motor incompatible members"}, nil},
		"member name":      {member(4, func(m *logix.Member) { m.Name = "Amps" }), []string{"type Motor incompatible members", "type Motor incompatible members"}, nil},
		"member size":      {member(5, func(m *logix.Member) { m.Info = 3 }), []string{"type Motor incompatible members"}, nil},
		"member no array":  {member(5, func(m *logix.Member) { *m = atom("Hours", cip.TypeINT, 0, 12) }), []string{"type Motor incompatible members"}, nil},
		"bit":              {member(3, func(m *logix.Member) { m.Info = 2 }), []string{"type Motor incompatible members"}, nil},
		"bit of another":   {member(3, func(m *logix.Member) { m.Offset = 5 }), []string{"type Motor incompatible members"}, nil},
		"host name":        {member(1, func(m *logix.Member) { m.Name = "ZZZZZZZZZZMotor2" }), []string{"type Motor incompatible members", "type Motor incompatible members", "type Motor incompatible members", "type Motor incompatible members"}, nil},
		"inner type": {func(tm []logix.Template, tags []demoTag) ([]logix.Template, []demoTag) {
			tm[0].Members[1] = atom("High", cip.TypeDINT, 0, 4)
			return tm, tags
		}, []string{"type Limits incompatible members"}, nil},
		"no program": {func(tm []logix.Template, tags []demoTag) ([]logix.Template, []demoTag) {
			return tm, tags[:12]
		}, []string{"program Program:Main incompatible missing", "tag Program:Main.LineSpeed incompatible missing", "tag Program:Main.Step incompatible missing", "tag Program:Main.Speed indeterminate missing"}, nil},
		"additional": {func(tm []logix.Template, tags []demoTag) ([]logix.Template, []demoTag) {
			rw := logix.AccessReadWrite
			return tm, append(tags, demoTag{"New", cip.TypeDINT, 0, nil, rw}, demoTag{"Local:1:I", cip.TypeDINT, 0, nil, rw}, demoTag{"Program:Other.X", cip.TypeDINT, 0, nil, rw})
		}, nil, []string{"tag New", "program Program:Other", "tag Program:Other.X"}},
	} {
		tm, tags := tc.change(demoTemplates(), demoTags())
		_, c := serve(t, tm, tags)
		r := compareWith(t, c, p)
		var got []string
		old := demoReasons()
		for _, x := range reasons(r) {
			if !slices.Contains(old, x) {
				got = append(got, x)
			}
		}
		var sides []string
		for _, d := range r.Declarations {
			for _, x := range d.Reasons {
				if x.Outcome == Incompatible || x.Code == CodeType {
					sides = append(sides, strings.TrimSpace(x.Member+" "+x.Required+" | "+x.Actual))
				}
			}
		}
		if want, ok := values[name]; ok && strings.Join(sides, "; ") != want {
			t.Errorf("%s: %q, want %q", name, strings.Join(sides, "; "), want)
		}
		want := slices.Clone(tc.want)
		want = slices.DeleteFunc(want, func(x string) bool { return slices.Contains(old, x) })
		if !reflect.DeepEqual(got, want) || !reflect.DeepEqual(additions(r), tc.additional) {
			t.Errorf("%s: additional %v\n%s", name, r.Additional, strings.Join(got, "\n"))
		}
		outcome := Indeterminate
		if strings.Contains(strings.Join(want, " "), " incompatible ") {
			outcome = Incompatible
		}
		if r.Outcome != outcome {
			t.Errorf("%s: %s, want %s", name, r.Outcome, outcome)
		}
	}
}

// What the demo project does not have: strings of the user, arrays of BOOL,
// parameters, produced tags, types that are not described or not seen.
func TestCompareControllerOtherTypes(t *testing.T) {
	str := `<DataType Name="Short" Family="StringFamily" Class="User"><Members>` + memberOf("LEN", "DINT", "") + memberOf("DATA", "SINT", `Dimension="8"`) + `</Members></DataType>`
	p := project(t, `<DataTypes>`+str+typeOf("Unused", memberOf("X", "DINT", ""))+typeOf("Bits", memberOf("B", "BOOL", `Dimension="64"`)+`<Member Name="Gone" DataType="DINT" ExternalAccess="None"/>`+memberOf("W", "TIMER", ""))+`</DataTypes>`+
		`<Tags>`+tagOf("S", "Short", "")+tagOf("Flags", "BOOL", `Dimensions="64"`)+tagOf("Few", "BOOL", `Dimensions="32"`)+tagOf("B", "Bits", "")+
		tagOf("T", "TIMER", "")+tagOf("When", "LDT", "")+tagOf("U", "ULINT", "")+aliasOf("In", "Local:1:I.Data", "Read/Write")+
		strings.Replace(tagOf("P", "DINT", ""), "Base", "Produced", 1)+strings.Replace(tagOf("Open", "DINT", ""), `ExternalAccess="Read/Write"`, "", 1)+
		strings.Replace(tagOf("Lost", "DINT", ""), `ExternalAccess="Read/Write"`, "", 1)+`</Tags>`+
		`<Programs><Program Name="M"><Tags>`+tagOf("Arg", "DINT", `Usage="InOut"`)+tagOf("Listed", "DINT", `Usage="Input"`)+`</Tags></Program><Program Name="Safe" Class="Safety"/></Programs>`)
	rw := logix.AccessReadWrite
	_, c := serve(t, []logix.Template{
		{ID: 0x210, Name: "SHORT", Handle: 0x2100, Size: 12, Members: []logix.Member{atom("LEN", cip.TypeDINT, 0, 0), atom("DATA", cip.TypeSINT, 8, 4)}},
		{ID: 0xF83, Name: "TIMER", Handle: 0x0F83, Size: 12, Members: []logix.Member{atom("CTL", cip.TypeDWORD, 0, 0), atom("PRE", cip.TypeDINT, 0, 4), atom("ACC", cip.TypeDINT, 0, 8)}},
		{ID: 0x211, Name: "Bits", Handle: 0x2110, Size: 20, Members: []logix.Member{atom("B", cip.TypeDWORD, 2, 0), nested("W", 0xF83, 0, 8)}},
	}, []demoTag{
		{"S", 0, 0x210, nil, rw}, {"Flags", cip.TypeBOOL, 0, []int{64}, rw}, {"Few", cip.TypeBOOL, 0, []int{64}, rw}, {"B", 0, 0x211, nil, rw},
		{"T", 0, 0xF83, nil, rw}, {"When", cip.TypeLINT, 0, nil, rw}, {"U", cip.TypeULINT, 0, nil, rw}, {"In", cip.TypeDINT, 0, nil, rw},
		{"P", cip.TypeDINT, 0, nil, rw}, {"Open", cip.TypeDINT, 0, nil, rw}, {"Program:M.Listed", cip.TypeDINT, 0, nil, rw}, {"Program:Safe.X", cip.TypeDINT, 0, nil, rw},
	})
	r := compareWith(t, c, p)
	want := []string{
		"type Bits indeterminate member-access", "type Bits indeterminate members",
		"type Short indeterminate member-access", "type Short indeterminate family",
		"type TIMER indeterminate type-not-described",
		"type Unused indeterminate member-access", "type Unused indeterminate type-not-seen",
		"program Program:Safe excluded excluded",
		"tag S indeterminate constant", "tag Flags indeterminate constant",
		"tag Few indeterminate constant", "tag Few incompatible dimensions",
		"tag B indeterminate constant", "tag T indeterminate constant",
		"tag When indeterminate constant", "tag When indeterminate type", "tag U indeterminate constant",
		"tag In indeterminate alias-target",
		"tag P indeterminate kind", "tag P indeterminate constant",
		"tag Open indeterminate access", "tag Open indeterminate constant", "tag Lost indeterminate missing",
		"tag Program:M.Arg indeterminate missing", "tag Program:M.Listed indeterminate usage", "tag Program:M.Listed indeterminate constant",
	}
	if got := reasons(r); !reflect.DeepEqual(got, want) || len(r.Additional) != 0 {
		t.Errorf("additional %v\n%s", r.Additional, strings.Join(got, "\n"))
	}
}

// An InOut parameter has no access of its own, so a listed one is no certain
// difference.
func TestCompareControllerParameter(t *testing.T) {
	p := project(t, `<Programs><Program Name="M"><Tags>`+tagOf("Arg", "DINT", `Usage="InOut"`)+`</Tags></Program></Programs>`)
	_, c := serve(t, nil, []demoTag{{"Program:M.Arg", cip.TypeDINT, 0, nil, logix.AccessReadOnly}})
	want := []string{
		"tag Program:M.Arg indeterminate access", "tag Program:M.Arg indeterminate usage", "tag Program:M.Arg indeterminate constant",
	}
	if got := reasons(compareWith(t, c, p)); !reflect.DeepEqual(got, want) {
		t.Errorf("%s", strings.Join(got, "\n"))
	}
}

// Without the option the access is not known, which is not taken for one.
func TestCompareControllerWithoutAccess(t *testing.T) {
	_, c := serve(t, demoTemplates(), demoTags())
	r, err := CompareController(testContext(t), testenv.Must(logix.New(c)), parse(t, readDemo(t)))
	must(t, err)
	for _, name := range []string{"LineSpeed", "Produced", "Pump"} {
		if !slices.Contains(reasons(r), "tag "+name+" indeterminate access") {
			t.Errorf("%s: %v", name, reasons(r))
		}
	}
}

// doer changes the answers of a controller.
type doer struct {
	client.Doer
	change func(req cip.Request, resp cip.Response, err error) (cip.Response, error)
}

func (d doer) Do(ctx context.Context, req cip.Request) (cip.Response, error) {
	resp, err := d.Doer.Do(ctx, req)
	return d.change(req, resp, err)
}

// isMark reports whether a request reads the change mark, class 0xAC.
func isMark(req cip.Request) bool { return reflect.DeepEqual(req.Path, cip.ObjectPath(0xAC, 1)) }

// What the client read before the comparison is not used for it.
func TestCompareControllerReadsAgain(t *testing.T) {
	ts, c := serve(t, nil, []demoTag{{"A", cip.TypeDINT, 0, nil, logix.AccessReadWrite}})
	lc := testenv.Must(logix.New(c, logix.WithExternalAccess()))
	if _, err := lc.Browse(testContext(t)); err != nil {
		t.Fatal(err)
	}
	must(t, ts.AddTag("B", cip.TypeDINT))
	r, err := CompareController(testContext(t), lc, project(t, `<Tags>`+tagOf("B", "DINT", "")+`</Tags>`))
	must(t, err)
	if want := []string{"tag A"}; r.Outcome != Indeterminate || !reflect.DeepEqual(additions(r), want) {
		t.Errorf("%s, %v, additional %v", r.Outcome, reasons(r), r.Additional)
	}

	// A template that was another one then.
	_, c = serve(t, demoTemplates(), demoTags())
	old := true
	lc = testenv.Must(logix.New(doer{c, func(_ cip.Request, resp cip.Response, err error) (cip.Response, error) {
		if old {
			resp.Data = bytes.ReplaceAll(resp.Data, []byte("High"), []byte("Long"))
		}
		return resp, err
	}}, logix.WithExternalAccess()))
	if _, err := lc.Template(testContext(t), 0x200); err != nil {
		t.Fatal(err)
	}
	old = false
	r, err = CompareController(testContext(t), lc, parse(t, readDemo(t)))
	must(t, err)
	if r.Outcome != Indeterminate {
		t.Errorf("%s, %v", r.Outcome, reasons(r))
	}
}

func TestCompareControllerChanges(t *testing.T) {
	ts, c := serve(t, demoTemplates(), demoTags())
	p := parse(t, readDemo(t))
	refused := &ethernetip.CIPError{Status: cip.StatusPathDestinationUnknown}
	broken := errors.New("broken")

	// A tag that is added during the comparison.
	marks := 0
	_, err := CompareController(testContext(t), testenv.Must(logix.New(doer{c, func(req cip.Request, resp cip.Response, err error) (cip.Response, error) {
		if isMark(req) {
			if marks++; marks == 1 {
				must(t, ts.AddTag("Late", cip.TypeDINT))
			}
		}
		return resp, err
	}})), p)
	if !errors.Is(err, logix.ErrChanged) || marks != 2 {
		t.Errorf("a change: %v after %d marks", err, marks)
	}
	// A controller without a mark: compared, and never compatible.
	r := compareWith(t, doer{c, func(req cip.Request, resp cip.Response, err error) (cip.Response, error) {
		if isMark(req) {
			return cip.Response{}, refused
		}
		return resp, err
	}}, project(t, ""))
	if want := []string{"controller  indeterminate change-mark"}; !reflect.DeepEqual(reasons(r), want) || r.Outcome != Indeterminate {
		t.Errorf("no mark: %s %v", r.Outcome, reasons(r))
	}
	if r.OutcomeAccepting(accept(CodeChange)...) != Indeterminate {
		t.Error("nothing compared, and the missing mark accepted")
	}
	// Errors are not results.
	for name, fail := range map[string]func(cip.Request, int) bool{
		"first mark":    func(r cip.Request, n int) bool { return isMark(r) && n == 1 },
		"second mark":   func(r cip.Request, n int) bool { return isMark(r) && n == 2 },
		"tag list":      func(r cip.Request, _ int) bool { return r.Service == cip.ServiceGetInstanceAttributeList },
		"no more marks": func(r cip.Request, n int) bool { return isMark(r) && n == 2 },
	} {
		marks, failure := 0, broken
		if name == "no more marks" {
			failure = refused
		}
		r, err := CompareController(testContext(t), testenv.Must(logix.New(doer{c, func(req cip.Request, resp cip.Response, err error) (cip.Response, error) {
			if isMark(req) {
				marks++
			}
			if fail(req, marks) {
				return cip.Response{}, failure
			}
			return resp, err
		}})), p)
		if r != nil || !errors.Is(err, failure) {
			t.Errorf("%s: %v, %v", name, r, err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := CompareController(ctx, testenv.Must(logix.New(c)), p); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
}

// A STRING under another template, names that a controller uses for something
// else, and templates and lists that fail or contradict themselves.
func TestCompareControllerOddities(t *testing.T) {
	rw := logix.AccessReadWrite
	str := func(name string) logix.Template {
		return logix.Template{ID: 0xF90, Name: name, Handle: 0x0F90, Size: 88, Members: []logix.Member{atom("LEN", cip.TypeDINT, 0, 0), atom("DATA", cip.TypeSINT, 82, 4)}}
	}
	outer := logix.Template{ID: 0x220, Name: "Outer", Handle: 0x2200, Size: 88, Members: []logix.Member{nested("Name", 0xF90, 0, 0)}}
	content := `<DataTypes>` + typeOf("Outer", memberOf("Name", "STRING", "")) + `</DataTypes><Tags>` + tagOf("O", "Outer", "") + tagOf("__X", "DINT", "") + `</Tags><Programs><Program Name="M"><Tags>` +
		tagOf("S", "STRING", "") + `</Tags></Program></Programs>`
	for name, want := range map[string][]string{
		logix.StringTemplate().Name: {"type Outer indeterminate member-access", "tag O indeterminate constant", "tag __X indeterminate constant", "tag __X incompatible kind", "tag Program:M.S indeterminate constant"},
		"STRING":                    {"type Outer indeterminate member-access", "tag O indeterminate constant", "tag __X indeterminate constant", "tag __X incompatible kind", "tag Program:M.S indeterminate constant"},
		"Text": {"type Outer indeterminate member-access", "type Outer incompatible members", "tag O indeterminate constant", "tag __X indeterminate constant", "tag __X incompatible kind",
			"tag Program:M.S indeterminate constant", "tag Program:M.S incompatible type"},
	} {
		_, c := serve(t, []logix.Template{str(name), outer}, []demoTag{{"O", 0, 0x220, nil, rw}, {"__X", cip.TypeDINT, 0, nil, rw}, {"Program:M.S", 0, 0xF90, nil, rw}})
		if got := reasons(compareWith(t, c, project(t, content))); !reflect.DeepEqual(got, want) {
			t.Errorf("%s:\n%s", name, strings.Join(got, "\n"))
		}
		broken := errors.New("broken")
		noString := doer{c, func(req cip.Request, resp cip.Response, err error) (cip.Response, error) {
			if reflect.DeepEqual(req.Path, cip.ObjectPath(cip.ClassTemplate, 0xF90)) {
				return cip.Response{}, broken
			}
			return resp, err
		}}
		for _, p := range []*l5x.Project{project(t, content), project(t, content[strings.Index(content, "<Programs>"):])} {
			if r, err := CompareController(testContext(t), testenv.Must(logix.New(noString)), p); r != nil || !errors.Is(err, broken) {
				t.Errorf("no template: %v, %v", r, err)
			}
		}
	}
	_, c := serve(t, demoTemplates(), demoTags())
	list := doer{c, func(req cip.Request, resp cip.Response, err error) (cip.Response, error) {
		resp.Data = bytes.ReplaceAll(resp.Data, []byte("Setpoint"), []byte("maxspeed"))
		return resp, err
	}}
	if r, err := CompareController(testContext(t), testenv.Must(logix.New(list)), parse(t, readDemo(t))); r != nil || !errors.Is(err, ethernetip.ErrProtocol) {
		t.Errorf("a name twice in the list: %v, %v", r, err)
	}
	member := doer{c, func(req cip.Request, resp cip.Response, err error) (cip.Response, error) {
		resp.Data = bytes.ReplaceAll(resp.Data, []byte("Running"), []byte("faulted"))
		return resp, err
	}}
	r := compareWith(t, member, parse(t, readDemo(t)))
	if d, _ := r.Declaration(DeclaredType, "Motor"); d.Outcome != Incompatible || d.Reasons[1].Member != "Faulted" || !strings.Contains(d.Reasons[1].Msg, "Faulted is twice") {
		t.Errorf("a member twice: %+v", d.Reasons)
	}
}

// A template that the comparison needs and cannot read is an error and no
// result. One that would only name what differs is not read at all: the
// difference is reported, with the number of the template.
func TestCompareControllerTemplateFails(t *testing.T) {
	tm := demoTemplates()
	// With the STRING first, the tag list needs no other type in Motor.
	tm[1].Members[6], tm[1].Members[7] = tm[1].Members[7], tm[1].Members[6]
	timer := logix.Template{ID: 0xF83, Name: "TIMER", Handle: 0x0F83, Size: 4, Members: []logix.Member{atom("PRE", cip.TypeDINT, 0, 0)}}
	rw := logix.AccessReadWrite
	_, c := serve(t, append(tm, timer), append(demoTags(), demoTag{"T1", 0, 0xF83, nil, rw}, demoTag{"T2", 0, 0xF83, nil, rw}))
	broken := errors.New("broken")
	reads := 0
	with := doer{c, func(req cip.Request, resp cip.Response, err error) (cip.Response, error) {
		// Limits, a member of Motor, and TIMER.
		if reflect.DeepEqual(req.Path, cip.ObjectPath(0x6C, 0x200)) || reflect.DeepEqual(req.Path, cip.ObjectPath(cip.ClassTemplate, 0xF83)) {
			reads++
			return cip.Response{}, broken
		}
		return resp, err
	}}
	motor := func(member string) string {
		return `<DataTypes>` + typeOf("Limits", "") + typeOf("Motor", member) + `</DataTypes><Tags>` + tagOf("Fans", "Motor", `Dimensions="2"`) + `</Tags>`
	}
	for name, content := range map[string]string{
		"additional member": motor(""), "type of a member": motor(memberOf("Limit", "DINT", "")),
		"tags": `<Tags>` + tagOf("T1", "DINT", "") + tagOf("T2", "REAL", "") + `</Tags>`,
	} {
		reads = 0
		r, err := CompareController(testContext(t), testenv.Must(logix.New(with)), project(t, content))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		differences := 0
		for _, d := range r.Declarations {
			for _, x := range d.Reasons {
				if x.Outcome == Incompatible && strings.HasPrefix(x.Actual, "structure 0x0") {
					differences++
				}
			}
		}
		want := 1
		if name == "tags" {
			want = 2
		}
		if r.Outcome != Incompatible || differences != want || reads != 0 {
			t.Errorf("%s: %s, %d differences with a number, %d reads", name, r.Outcome, differences, reads)
		}
	}
	p := project(t, motor(memberOf("Limit", "Limits", "")))
	if r, err := CompareController(testContext(t), testenv.Must(logix.New(with)), p); r != nil || !errors.Is(err, broken) || strings.Contains(err.Error(), "tag ") {
		t.Errorf("needed: %v, %v", r, err)
	}
}

// What a member is that only the controller has.
func TestCompareControllerAdditionalMembers(t *testing.T) {
	tm, tags := demoTemplates(), demoTags()
	tm[1].Members[5].Type = logix.NewAtomicType(cip.TypeDWORD, 1, 0) // Hours: an array of BOOL is listed as DWORDs
	p := project(t, `<DataTypes>`+typeOf("Motor", memberOf("Current", "INT", `Dimension="2"`))+`</DataTypes><Tags>`+tagOf("Fans", "Motor", `Dimensions="2"`)+`</Tags>`)
	_, c := serve(t, tm, tags)
	d, ok := compareWith(t, c, p).Declaration(DeclaredType, "Motor")
	if !ok {
		t.Fatal("no type Motor")
	}
	got := map[string]string{}
	for _, x := range d.Reasons {
		if x.Code == CodeMembers {
			got[x.Member] = x.Required + " | " + x.Actual
		}
	}
	for name, want := range map[string]string{"Running": " | BOOL at bit 0", "Hours": " | BOOL[128]", "Limit": " | Limits", "Current": "INT[2] | REAL"} {
		if got[name] != want {
			t.Errorf("%s: %q, want %q (%v)", name, got[name], want, got)
		}
	}
}
