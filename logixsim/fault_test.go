// SPDX-License-Identifier: MIT

package logixsim

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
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

// listen serves the controller at addr until stop or the end of the test.
func listen(t testing.TB, c *Controller, addr string) (at string, stop func()) {
	t.Helper()
	srv, err := server.New(server.WithIOAddress("127.0.0.1:0"), server.WithIdentity(c.Identity()))
	must(t, err)
	c.Attach(srv)
	must(t, srv.Listen(addr))
	done := make(chan struct{})
	go func() { _ = srv.Serve(); close(done) }()
	stop = func() { _ = srv.Close(); <-done }
	t.Cleanup(stop)
	return srv.Addr().String(), stop
}

// connect returns a client that waits for an answer for d.
func connect(t testing.TB, addr string, d time.Duration) *logix.Client {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cl, err := client.Dial(ctx, addr, client.WithTimeout(d))
	must(t, err)
	t.Cleanup(func() { _ = cl.Close() })
	return testenv.Must(logix.New(cl))
}

func inject(t testing.TB, c *Controller, f Fault) *Injected {
	t.Helper()
	i, err := c.Inject(f)
	must(t, err)
	return i
}

func valueOf(t testing.TB, c *Controller, tag string) int64 {
	t.Helper()
	v, err := c.Tags().Get(tag)
	must(t, err)
	n, err := v.Int(0)
	must(t, err)
	return n
}

// What a client can say of a write after each fault, and what the tag has: a
// write is sent once, and "unknown" is said for both outcomes that cannot be
// told apart.
func TestFaultsOfAWrite(t *testing.T) {
	const wait = 300 * time.Millisecond
	for _, x := range []struct {
		fault   Fault
		outcome logix.Outcome
		err     error
		written bool
	}{
		{Fault{Kind: FaultRefuse, Status: cip.StatusResourceUnavailable}, logix.OutcomeRefused, nil, false},
		{Fault{Kind: FaultDelay, Delay: 20 * time.Millisecond}, logix.OutcomeWritten, nil, true},
		{Fault{Kind: FaultLateAnswer, Delay: 20 * time.Millisecond}, logix.OutcomeWritten, nil, true},
		{Fault{Kind: FaultLateAnswer, Delay: 3 * wait}, logix.OutcomeUnknown, ethernetip.ErrTimeout, true},
		{Fault{Kind: FaultLostAnswer}, logix.OutcomeUnknown, ethernetip.ErrTimeout, true},
		{Fault{Kind: FaultDisconnect}, logix.OutcomeUnknown, ethernetip.ErrConnectionLost, false},
		{Fault{Kind: FaultDisconnectAfter}, logix.OutcomeUnknown, ethernetip.ErrConnectionLost, true},
	} {
		t.Run(x.fault.Kind.String()+" "+x.outcome.String(), func(t *testing.T) {
			t.Parallel()
			c := simulate(t, file(t, demoFile))
			var writes atomic.Int32
			c.Tags().OnWrite(func(string) { writes.Add(1) })
			before := valueOf(t, c, "LineSpeed")
			addr, _ := listen(t, c, "127.0.0.1:0")
			x.fault.Tag, x.fault.Writes, x.fault.Times = "linespeed", true, 1
			i := inject(t, c, x.fault)
			ctx := context.Background()
			lc := connect(t, addr, wait)
			err := writeDINT(ctx, lc, "LineSpeed", 4321)
			if got := logix.OutcomeOf(err); got != x.outcome || x.err != nil && !errors.Is(err, x.err) {
				t.Errorf("the client says %v: %v", got, err)
			}
			want, count := before, int32(0)
			if x.written {
				want, count = 4321, 1
			}
			if got := valueOf(t, c, "LineSpeed"); got != want || writes.Load() != count {
				t.Errorf("the tag is %d after %d writes, want %d after %d", got, writes.Load(), want, count)
			}
			if i.Hits() != 1 {
				t.Errorf("%d hits", i.Hits())
			}
			// The fault has ended, and another client is served.
			if got, err := readDINT(ctx, connect(t, addr, 10*time.Second), "LineSpeed"); err != nil || got != want {
				t.Errorf("afterwards: %d %v", got, err)
			}
		})
	}
}

// A write whose client gave up waiting takes effect later, also when the client
// closed its connection, and does not when the server closed.
func TestDelayBeyondTheClient(t *testing.T) {
	for _, x := range []struct {
		name                     string
		closeClient, closeServer bool
	}{{"waits no longer", false, false}, {"client closed", true, false}, {"server closed", false, true}} {
		t.Run(x.name, func(t *testing.T) {
			t.Parallel()
			c := simulate(t, file(t, demoFile))
			before := valueOf(t, c, "LineSpeed")
			addr, stop := listen(t, c, "127.0.0.1:0")
			inject(t, c, Fault{Kind: FaultDelay, Delay: 500 * time.Millisecond})
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			cl, err := client.Dial(ctx, addr, client.WithTimeout(100*time.Millisecond))
			must(t, err)
			defer func() { _ = cl.Close() }()
			if err := writeDINT(ctx, testenv.Must(logix.New(cl)), "LineSpeed", 4321); logix.OutcomeOf(err) != logix.OutcomeUnknown {
				t.Errorf("the client says %v", err)
			}
			if x.closeServer {
				stop() // waits for the request in hand
				if got := valueOf(t, c, "LineSpeed"); got != before {
					t.Errorf("written after the server closed: %d", got)
				}
				return
			}
			if x.closeClient {
				_ = cl.Close()
			}
			for end := time.Now().Add(10 * time.Second); valueOf(t, c, "LineSpeed") != 4321; time.Sleep(5 * time.Millisecond) {
				if time.Now().After(end) {
					t.Fatal("never written")
				}
			}
		})
	}
}

// Which requests a fault is for.
func TestFaultSelects(t *testing.T) {
	c := simulate(t, file(t, demoFile))
	ctx, cl := dial(t, c)
	lc := testenv.Must(logix.New(cl))
	refuse := func(f Fault) *Injected {
		f.Kind, f.Status = FaultRefuse, cip.StatusResourceUnavailable
		return inject(t, c, f)
	}
	read := func(tag string) bool { _, err := lc.Read(ctx, tag, 1); return err == nil }
	write := func(tag string) bool { return writeDINT(ctx, lc, tag, 1) == nil }

	i := refuse(Fault{Tag: "LineSpeed", Reads: true, Skip: 1, Times: 2})
	if got := []bool{read("LineSpeed"), read("Setpoint"), write("LineSpeed"), read("LineSpeed"), read("LineSpeed"), read("LineSpeed")}; !slices.Equal(got, []bool{true, true, true, false, false, true}) || i.Hits() != 2 {
		t.Errorf("reads, one passes and two do not: %v, %d hits", got, i.Hits())
	}
	i.Remove()
	i.Remove()

	// An alias by its own name, and the storage by all names.
	i = refuse(Fault{Tag: "PumpSpeed"})
	if read("PumpSpeed") || !read("Pump.Speed") {
		t.Error("an alias")
	}
	i.Remove()
	i = refuse(Fault{Tag: "Pump"})
	if read("PumpSpeed") || read("Pump.Speed") || read("Program:Main.Speed") || !read("LineSpeed") {
		t.Error("a tag with aliases")
	}
	i.Remove()

	// The first one set counts, then the next.
	first := refuse(Fault{Times: 1})
	second := refuse(Fault{Writes: true})
	if read("LineSpeed") || !read("LineSpeed") || write("LineSpeed") || first.Hits() != 1 || second.Hits() != 1 {
		t.Errorf("two faults: %d, %d hits", first.Hits(), second.Hits())
	}
	second.Remove()

	// One tag of several, each with its own outcome.
	refuse(Fault{Tag: "MaxSpeed"})
	rs, err := lc.ReadTags(ctx, []logix.TagRead{{Tag: "LineSpeed", Count: 1}, {Tag: "MaxSpeed", Count: 1}, {Tag: "Produced", Count: 1}})
	if err != nil || rs[0].Err != nil || rs[1].Err == nil || rs[2].Err != nil {
		t.Errorf("several tags: %v %v", rs, err)
	}
}

func TestInjectRefuses(t *testing.T) {
	c := simulate(t, file(t, demoFile))
	for _, f := range []Fault{
		{}, {Kind: FaultDisconnectAfter + 1}, {Kind: FaultRefuse}, {Kind: FaultLostAnswer, Status: 1},
		{Kind: FaultDelay}, {Kind: FaultLateAnswer, Delay: -1}, {Kind: FaultLostAnswer, Delay: 1}, {Kind: FaultDisconnect, Delay: -1},
		{Kind: FaultLostAnswer, Skip: -1}, {Kind: FaultLostAnswer, Times: -1}, {Kind: FaultLostAnswer, Tag: "None"}, {Kind: FaultLostAnswer, Tag: "Pump.Speed"},
	} {
		if _, err := c.Inject(f); !errors.Is(err, ethernetip.ErrInvalidOption) {
			t.Errorf("%+v: %v", f, err)
		}
	}
	if len(c.faults) != 0 {
		t.Errorf("%d faults set", len(c.faults))
	}
	if s := FaultKind(99).String() + " " + FaultKind(0).String(); s != "FaultKind(99) FaultKind(0)" {
		t.Error(s)
	}
}

// secondProject is the demo project with LineSpeed, its first tag, as another
// type.
func secondProject(t testing.TB) *l5x.Project {
	return project(t, "<Tags>"+tag("LineSpeed", "REAL", `Constant="false" `+rw, "")+"</Tags>")
}

// Another project in the running controller: a binding ends before it writes,
// the player ends, the report is that of the new project, faults stay.
func TestLoad(t *testing.T) {
	c := simulate(t, file(t, demoFile))
	ctx, cl := dial(t, c)
	lc := testenv.Must(logix.New(cl))
	b, err := logix.Bind[int32](ctx, lc, "LineSpeed")
	must(t, err)
	p, err := c.Play(ramp(0))
	must(t, err)
	old := c.Report()
	i := inject(t, c, Fault{Kind: FaultRefuse, Status: cip.StatusResourceUnavailable, Times: 1, Reads: true})

	if err := c.Load(nil); !errors.Is(err, ethernetip.ErrInvalidOption) || !slices.Equal(c.Report().Served, old.Served) {
		t.Errorf("no project: %v", err)
	}
	must(t, c.Load(secondProject(t)))
	if got := c.Report().Served; !slices.Equal(got, []string{"LineSpeed"}) {
		t.Errorf("served %v", got)
	}
	if err := b.Write(ctx, 5); !errors.Is(err, logix.ErrChanged) || logix.OutcomeOf(err) != logix.OutcomeNotSent {
		t.Errorf("a binding of the old project: %v", err)
	}
	if err := p.Advance(time.Hour); !errors.Is(err, logix.ErrChanged) {
		t.Errorf("the player: %v", err)
	}
	if _, err := lc.Read(ctx, "LineSpeed", 1); err == nil || i.Hits() != 1 {
		t.Errorf("the fault: %v", err)
	}
	if v, err := lc.Read(ctx, "LineSpeed", 1); err != nil || v.Type != cip.TypeREAL {
		t.Errorf("the new tag: %v %v", v, err)
	}
	// The first project again: start values.
	must(t, c.Load(file(t, demoFile)))
	if got, want := valueOf(t, c, "LineSpeed"), valueOf(t, simulate(t, file(t, demoFile)), "LineSpeed"); got != want || !slices.Equal(c.Report().Served, old.Served) {
		t.Errorf("reloaded: %d, want %d", got, want)
	}
}

// A request that waits in a fault while the project is replaced is refused,
// and writes into neither.
func TestLoadDuringADelay(t *testing.T) {
	c := simulate(t, file(t, demoFile))
	addr, _ := listen(t, c, "127.0.0.1:0")
	i := inject(t, c, Fault{Kind: FaultDelay, Delay: 200 * time.Millisecond})
	done := make(chan error)
	lc := connect(t, addr, 10*time.Second)
	go func() { done <- writeDINT(context.Background(), lc, "LineSpeed", 4321) }()
	for i.Hits() == 0 {
		time.Sleep(time.Millisecond)
	}
	must(t, c.Load(file(t, demoFile)))
	var e *ethernetip.CIPError
	if err := <-done; !errors.As(err, &e) || e.Status != cip.StatusDeviceStateConflict {
		t.Errorf("%v", err)
	}
	if got := valueOf(t, c, "LineSpeed"); got == 4321 {
		t.Error("written into the new project")
	}
}

// A restart: the server ends and another one listens on its address. The
// client is told, and goes on with a new connection; the values are still there.
func TestRestart(t *testing.T) {
	c := simulate(t, file(t, demoFile))
	addr, stop := listen(t, c, "127.0.0.1:0")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	lc := connect(t, addr, 5*time.Second)
	must(t, writeDINT(ctx, lc, "LineSpeed", 4321))
	mark, err := lc.ReadChangeMark(ctx)
	must(t, err)
	stop()
	if _, err := readDINT(ctx, lc, "LineSpeed"); err == nil {
		t.Error("read from a server that ended")
	}
	if cl, err := client.Dial(ctx, addr); err == nil {
		_ = cl.Close()
		t.Error("connected to a server that ended")
	}
	listen(t, c, addr)
	lc = connect(t, addr, 5*time.Second)
	if got, err := readDINT(ctx, lc, "LineSpeed"); err != nil || got != 4321 {
		t.Errorf("after the restart: %d %v", got, err)
	}
	if again, err := lc.ReadChangeMark(ctx); err != nil || again != mark {
		t.Errorf("another change mark: %v", err)
	}
}

// Faults, projects and clients at the same time.
func TestFaultsConcurrent(t *testing.T) {
	c := simulate(t, file(t, demoFile))
	addr, _ := listen(t, c, "127.0.0.1:0")
	p := file(t, demoFile)
	var wg sync.WaitGroup
	for range 3 {
		lc := connect(t, addr, 10*time.Second)
		wg.Go(func() {
			for n := range 50 {
				if err := writeDINT(context.Background(), lc, "LineSpeed", int32(n)); logix.OutcomeOf(err) == logix.OutcomeUnknown {
					t.Errorf("write: %v", err)
				}
			}
		})
	}
	wg.Go(func() {
		for range 20 {
			i, err := c.Inject(Fault{Kind: FaultRefuse, Status: cip.StatusResourceUnavailable, Times: 2})
			if err != nil {
				t.Error(err)
				return
			}
			_, _ = i.Hits(), c.Report()
			i.Remove()
		}
	})
	wg.Go(func() {
		for range 20 {
			if err := c.Load(p); err != nil {
				t.Error(err)
			}
		}
	})
	wg.Wait()
	if !strings.Contains(strings.Join(c.Report().Served, " "), "LineSpeed") {
		t.Error("no LineSpeed")
	}
}

// A refusal is a definite one: of every general status, Inject takes those after
// which a client knows that nothing was written, and the client says so.
func TestRefusalIsDefinite(t *testing.T) {
	c := simulate(t, file(t, demoFile))
	ctx, cl := dial(t, c)
	lc := testenv.Must(logix.New(cl))
	before, taken := valueOf(t, c, "LineSpeed"), 0
	for n := range 256 {
		st := cip.GeneralStatus(n)
		i, err := c.Inject(Fault{Kind: FaultRefuse, Status: st, Tag: "LineSpeed", Times: 1})
		definite := n != 0 && logix.OutcomeOf(&ethernetip.CIPError{Status: st}) == logix.OutcomeRefused
		if definite != (err == nil) || !definite && !errors.Is(err, ethernetip.ErrInvalidOption) {
			t.Errorf("status %v: %v", st, err)
		}
		if err != nil {
			continue
		}
		taken++
		if err := writeDINT(ctx, lc, "LineSpeed", 4321); logix.OutcomeOf(err) != logix.OutcomeRefused || i.Hits() != 1 {
			t.Errorf("status %v: the client says %v: %v", st, logix.OutcomeOf(err), err)
		}
		i.Remove()
	}
	if got := valueOf(t, c, "LineSpeed"); got != before || taken < 200 {
		t.Errorf("the tag is %d, %d statuses taken", got, taken)
	}
	for _, st := range []cip.GeneralStatus{cip.StatusConnectionFailure, cip.StatusConnectionLost, cip.StatusInvalidReply, cip.StatusPartialTransfer, cip.StatusReplyDataTooLarge, cip.StatusRoutingResponseTooLarge} {
		if _, err := c.Inject(Fault{Kind: FaultRefuse, Status: st}); !errors.Is(err, ethernetip.ErrInvalidOption) {
			t.Errorf("status %v, after which the write may have been done: %v", st, err)
		}
	}
}

// What a binding says of a write when the project is replaced by one with the
// same tag of the same type, by the moment of the replacement. The mark is
// asked before and after the write, in requests of their own.
func TestBindingAcrossLoad(t *testing.T) {
	type when int
	const (
		before     when = iota // before the change mark is asked
		between                // after it was asked, before the write is served
		waiting                // while the write waits in a fault
		afterwards             // after the write, before the mark is asked again
	)
	for _, x := range []struct {
		name    string
		when    when
		outcome logix.Outcome
		changed bool // ErrChanged
		written bool // into the new project
	}{
		{"before", before, logix.OutcomeNotSent, true, false},
		{"between the check and the write", between, logix.OutcomeUnknown, true, true},
		{"while the write waits", waiting, logix.OutcomeRefused, false, false},
		{"after the write", afterwards, logix.OutcomeUnknown, true, false},
	} {
		t.Run(x.name, func(t *testing.T) {
			t.Parallel()
			c, other := simulate(t, file(t, demoFile)), file(t, demoFile)
			start := valueOf(t, c, "LineSpeed")
			var armed atomic.Bool
			var loads, writes atomic.Int32
			load := func(at when) {
				if at == x.when && armed.CompareAndSwap(true, false) {
					loads.Add(1)
					if err := c.Load(other); err != nil {
						t.Error(err)
					}
				}
			}
			srv, err := server.New(server.WithIOAddress("127.0.0.1:0"), server.WithAuthorizer(func(_ context.Context, op server.Operation) error {
				if op.Kind == server.OpRequest && op.Request.Service == cip.ServiceWriteTag {
					load(between)
				}
				return nil
			}))
			must(t, err)
			c.Attach(srv)
			must(t, srv.Listen("127.0.0.1:0"))
			done := make(chan struct{})
			go func() { _ = srv.Serve(); close(done) }()
			t.Cleanup(func() { _ = srv.Close(); <-done })
			c.Tags().CheckWrite(func(context.Context, string, logix.Value) cip.GeneralStatus { load(waiting); return cip.StatusSuccess })
			c.Tags().OnWrite(func(string) { writes.Add(1); load(afterwards) })

			lc := connect(t, srv.Addr().String(), 10*time.Second)
			b, err := logix.Bind[int32](context.Background(), lc, "LineSpeed")
			must(t, err)
			armed.Store(true)
			load(before)
			err = b.Write(context.Background(), 4321)
			if got := logix.OutcomeOf(err); got != x.outcome || errors.Is(err, logix.ErrChanged) != x.changed || loads.Load() != 1 {
				t.Errorf("the binding says %v: %v (%d loads)", got, err, loads.Load())
			}
			if x.outcome == logix.OutcomeUnknown && !errors.Is(err, logix.ErrOutcomeUnknown) {
				t.Errorf("not ErrOutcomeUnknown: %v", err)
			}
			want := start
			if x.written {
				want = 4321
			}
			if got := valueOf(t, c, "LineSpeed"); got != want {
				t.Errorf("the new project has %d, want %d", got, want)
			}
			// Nothing is sent again, and the binding has ended in each case.
			n := writes.Load()
			if err := b.Write(context.Background(), 1); !errors.Is(err, logix.ErrChanged) || logix.OutcomeOf(err) != logix.OutcomeNotSent || writes.Load() != n || n > 1 {
				t.Errorf("the next write: %v, %d writes", err, writes.Load())
			}
		})
	}
}

// A Class 3 connection that times out while a request waits in a fault: the
// request was received and is carried out once, no answer comes, and the
// session goes on. What is sent on the connection after that is not done.
func TestClass3ExpiresInAFault(t *testing.T) {
	for _, kind := range []FaultKind{FaultDelay, FaultLateAnswer} {
		t.Run(kind.String(), func(t *testing.T) {
			t.Parallel()
			c := simulate(t, file(t, demoFile))
			var writes atomic.Int32
			c.Tags().OnWrite(func(string) { writes.Add(1) })
			expired := make(chan struct{})
			srv, err := server.New(server.WithIOAddress("127.0.0.1:0"), server.WithSecurityEvents(func(e server.SecurityEvent) {
				if e.Kind == server.EventCIPConnectionClosed && errors.Is(e.Err, ethernetip.ErrTimeout) {
					close(expired)
				}
			}))
			must(t, err)
			c.Attach(srv)
			must(t, srv.Listen("127.0.0.1:0"))
			done := make(chan struct{})
			go func() { _ = srv.Serve(); close(done) }()
			t.Cleanup(func() { _ = srv.Close(); <-done })
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			cl, err := client.Dial(ctx, srv.Addr().String(), client.WithTimeout(1500*time.Millisecond))
			must(t, err)
			defer func() { _ = cl.Close() }()
			cn, err := cl.OpenConnection(ctx, client.ConnectionOptions{Timeout: 200 * time.Millisecond})
			must(t, err)
			i := inject(t, c, Fault{Kind: kind, Delay: 800 * time.Millisecond, Times: 1})

			err = writeDINT(ctx, testenv.Must(logix.New(cn)), "LineSpeed", 4321)
			if logix.OutcomeOf(err) != logix.OutcomeUnknown {
				t.Errorf("the client says %v", err)
			}
			select {
			case <-expired:
			case <-ctx.Done():
				t.Fatal("the connection did not time out")
			}
			if got := valueOf(t, c, "LineSpeed"); got != 4321 || writes.Load() != 1 || i.Hits() != 1 {
				t.Errorf("the tag is %d after %d writes, %d hits", got, writes.Load(), i.Hits())
			}
			if err := writeDINT(ctx, testenv.Must(logix.New(cn)), "LineSpeed", 1); err == nil || writes.Load() != 1 {
				t.Errorf("on the connection that ended: %v, %d writes", err, writes.Load())
			}
			// Its TCP connection and session are still there.
			if srv.Sessions() != 1 {
				t.Errorf("%d sessions", srv.Sessions())
			}
			if got, err := readDINT(ctx, testenv.Must(logix.New(cl)), "LineSpeed"); err != nil || got != 4321 {
				t.Errorf("unconnected, on the same session: %d %v", got, err)
			}
		})
	}
}
