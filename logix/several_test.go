// SPDX-License-Identifier: MIT

package logix

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/client"
	"github.com/otfabric/go-ethernetip/internal/testenv"
	"github.com/otfabric/go-ethernetip/server"
)

func dint(t testing.TB, vs ...int64) Value {
	t.Helper()
	v, err := Ints(cip.TypeDINT, vs...)
	must(t, err)
	return v
}

func symbolOf(r cip.Request) string { return r.Path[0].(cip.SymbolSegment).Name }

func TestReadTags(t *testing.T) {
	m := &multiDoer{fakeDoer: fakeDoer{t: t}}
	m.answer = func(r cip.Request) cip.Response {
		resp := cip.Response{Service: r.Service}
		switch symbolOf(r) {
		case "A":
			resp.Data = []byte{0xC4, 0, 1, 0, 0, 0, 2, 0, 0, 0}
		case "Short":
			resp.Data = []byte{0xC4, 0, 1, 0, 0, 0}
		case "Nope":
			resp.Status = cip.StatusPathDestinationUnknown
		case "Large", "Larger":
			resp.Status = cip.StatusPartialTransfer
		}
		return resp
	}
	// The two that did not fit are read alone, and one then fails.
	m.resps = []cip.Response{ok(0xC3, 0, 7, 0), {Status: cip.StatusPathDestinationUnknown}}
	rs, err := testenv.Must(New(m)).ReadTags(ctx, []TagRead{{"A", 2}, {"Nope", 1}, {"Short", 2}, {"Large", 1}, {"Larger", 1}, {"1bad", 1}, {"Zero", 0}})
	if err != nil || len(rs) != 7 || len(m.batches) != 1 || len(m.batches[0]) != 5 || len(m.reqs) != 2 {
		t.Fatalf("%+v %v, %d batches", rs, err, len(m.batches))
	}
	if x, _ := rs[0].Value.Int(1); rs[0].Err != nil || x != 2 {
		t.Errorf("A: %+v", rs[0])
	}
	if st, _ := ethernetip.StatusOf(rs[1].Err); st != cip.StatusPathDestinationUnknown {
		t.Errorf("Nope: %v", rs[1].Err)
	}
	if !errors.Is(rs[2].Err, ethernetip.ErrProtocol) {
		t.Errorf("Short: %v", rs[2].Err)
	}
	if x, _ := rs[3].Value.Int(0); rs[3].Err != nil || x != 7 {
		t.Errorf("Large: %+v", rs[3])
	}
	if rs[4].Err == nil || !errors.Is(rs[5].Err, ErrTagName) || !errors.Is(rs[6].Err, ethernetip.ErrInvalidOption) {
		t.Errorf("%v, %v, %v", rs[4].Err, rs[5].Err, rs[6].Err)
	}
	// The packet as a whole did not fit: every tag is read alone.
	m = &multiDoer{fakeDoer: fakeDoer{t: t, resps: []cip.Response{ok(0xC3, 0, 7, 0), ok(0xC3, 0, 8, 0)}}}
	m.mspErr = &ethernetip.CIPError{Status: cip.StatusReplyDataTooLarge}
	rs, err = testenv.Must(New(m)).ReadTags(ctx, []TagRead{{"A", 1}, {"B", 1}})
	if err != nil || rs[0].Err != nil || rs[1].Err != nil || len(m.reqs) != 2 {
		t.Fatalf("%+v %v", rs, err)
	}
	// An exchange that fails ends the reading.
	m = &multiDoer{fakeDoer: fakeDoer{t: t}, mspErr: ethernetip.ErrTimeout}
	if _, err := testenv.Must(New(m)).ReadTags(ctx, []TagRead{{"A", 1}}); !errors.Is(err, ethernetip.ErrTimeout) {
		t.Fatal(err)
	}
}

func TestOutcomeOf(t *testing.T) {
	ce := func(st cip.GeneralStatus) error { return fmt.Errorf("x: %w", &ethernetip.CIPError{Status: st}) }
	for _, c := range []struct {
		err  error
		want Outcome
	}{
		{nil, OutcomeWritten},
		{ce(cip.StatusPrivilegeViolation), OutcomeRefused},
		{ce(cip.StatusServiceNotSupported), OutcomeRefused},
		{ce(cip.StatusConnectionFailure), OutcomeUnknown},
		{ce(cip.StatusConnectionLost), OutcomeUnknown},
		{ce(cip.StatusReplyDataTooLarge), OutcomeUnknown},
		{ce(cip.StatusRoutingResponseTooLarge), OutcomeUnknown},
		{ethernetip.ErrTimeout, OutcomeUnknown},
		{ethernetip.ErrConnectionLost, OutcomeUnknown},
		{ethernetip.ErrProtocol, OutcomeUnknown},
		{ethernetip.ErrClosed, OutcomeUnknown},
		{context.Canceled, OutcomeUnknown},
		{ethernetip.ErrNotConnected, OutcomeNotSent},
		{ethernetip.ErrInvalidOption, OutcomeNotSent},
		{&client.RefusedError{}, OutcomeNotSent},
		{fmt.Errorf("%w: %w", ErrNoChangeMark, ce(cip.StatusPathDestinationUnknown)), OutcomeNotSent},
		{ErrChanged, OutcomeNotSent},
		{fmt.Errorf("%w: %w", ErrOutcomeUnknown, ErrChanged), OutcomeUnknown},
	} {
		if got := OutcomeOf(c.err); got != c.want {
			t.Errorf("%v: %v, want %v", c.err, got, c.want)
		}
	}
	for o, want := range map[Outcome]string{OutcomeNotSent: "not sent", OutcomeWritten: "written", OutcomeRefused: "refused", OutcomeUnknown: "unknown"} {
		if o.String() != want {
			t.Errorf("%d: %s", o, o)
		}
	}
}

func outcomes(rs []WriteResult) string {
	var out []string
	for _, r := range rs {
		out = append(out, r.Outcome.String())
	}
	return strings.Join(out, ",")
}

func TestWriteTags(t *testing.T) {
	big := Value{Type: cip.TypeSINT, Count: 100, Data: make([]byte, 100)}
	answer := func(r cip.Request) cip.Response {
		if symbolOf(r) == "Refused" {
			return cip.Response{Service: r.Service, Status: cip.StatusPrivilegeViolation}
		}
		return cip.Response{Service: r.Service}
	}
	// A refusal does not hold back the others; what cannot be sent is not.
	m := &multiDoer{fakeDoer: fakeDoer{t: t}, answer: answer}
	rs, err := testenv.Must(New(m)).WriteTags(ctx, []TagWrite{{"A", dint(t, 1)}, {"Refused", dint(t, 1)}, {"1bad", dint(t, 1)}, {"Empty", Value{}}, {"B", dint(t, 1)}})
	if err != nil || outcomes(rs) != "written,refused,not sent,not sent,written" || len(m.batches) != 1 {
		t.Fatalf("%s %v", outcomes(rs), err)
	}
	for _, r := range rs {
		if (r.Err == nil) != (r.Outcome == OutcomeWritten) {
			t.Errorf("%+v", r)
		}
	}
	// The packet gets no answer: its tags are unknown, the rest not sent,
	// and nothing goes out again.
	m = &multiDoer{fakeDoer: fakeDoer{t: t}, answer: answer, mspErr: ethernetip.ErrTimeout}
	var many []TagWrite
	for i := range 12 {
		many = append(many, TagWrite{fmt.Sprintf("Tag%02d", i), dint(t, 1)})
	}
	rs, err = testenv.Must(New(m, WithMaxData(128))).WriteTags(ctx, many)
	sent := len(m.batches[0])
	want := strings.Repeat("unknown,", sent) + strings.TrimSuffix(strings.Repeat("not sent,", 12-sent), ",")
	if !errors.Is(err, ethernetip.ErrTimeout) || len(m.batches) != 1 || sent == 12 || outcomes(rs) != want {
		t.Fatalf("%d packets, %s %v", len(m.batches), outcomes(rs), err)
	}
	if !errors.Is(rs[0].Err, ErrOutcomeUnknown) || !errors.Is(rs[0].Err, ethernetip.ErrTimeout) || errors.Is(rs[11].Err, ErrOutcomeUnknown) {
		t.Fatalf("%v, %v", rs[0].Err, rs[11].Err)
	}
	// A large value goes in its turn, in fragments; when the second one is
	// refused a part was taken, and the writing ends.
	m = &multiDoer{fakeDoer: fakeDoer{t: t, resps: []cip.Response{ok(), {Status: cip.StatusTooMuchData}}}, answer: answer}
	rs, err = testenv.Must(New(m, WithMaxData(64))).WriteTags(ctx, []TagWrite{{"A", dint(t, 1)}, {"Big", big}, {"B", dint(t, 1)}})
	if !errors.Is(err, ErrOutcomeUnknown) || outcomes(rs) != "written,unknown,not sent" || len(m.reqs) != 2 {
		t.Fatalf("%s %v", outcomes(rs), err)
	}
	// Refused at the first fragment: nothing was taken, and the next goes on.
	m = &multiDoer{fakeDoer: fakeDoer{t: t, resps: []cip.Response{{Status: cip.StatusTooMuchData}}}, answer: answer}
	rs, err = testenv.Must(New(m, WithMaxData(64))).WriteTags(ctx, []TagWrite{{"Big", big}, {"B", dint(t, 1)}})
	if err != nil || outcomes(rs) != "refused,written" {
		t.Fatalf("%s %v", outcomes(rs), err)
	}
}

// loseAnswers makes the server take every write and end the connection before
// it answers; it returns the count of the writes taken.
func loseAnswers(ts *TagServer, srv *server.Server) *atomic.Int32 {
	n := new(atomic.Int32)
	var peer server.Peer
	ts.CheckWrite(func(ctx context.Context, _ string, _ Value) cip.GeneralStatus {
		peer, _ = server.PeerOf(ctx)
		return cip.StatusSuccess
	})
	ts.OnWrite(func(string) { n.Add(1); srv.Disconnect(peer.Conn) })
	return n
}

// An answer that never comes: the server took the write, and saw it once.
func TestWriteTagsLostAnswer(t *testing.T) {
	ts, srv, _, cl := liveTagServer(t)
	must(t, ts.AddTag("Other", cip.TypeDINT))
	n := loseAnswers(ts, srv)
	rs, err := testenv.Must(New(cl)).WriteTags(ctx, []TagWrite{{"Count", dint(t, 7)}})
	if err == nil || outcomes(rs) != "unknown" || !errors.Is(rs[0].Err, ErrOutcomeUnknown) {
		t.Fatalf("%s %v", outcomes(rs), err)
	}
	if v, _ := ts.Get("Count"); n.Load() != 1 || !bytes.Equal(v.Data, dint(t, 7).Data) {
		t.Fatalf("written %d times, %v", n.Load(), v)
	}
}

func TestReadWriteTagsServer(t *testing.T) {
	ts, _, c, _ := liveTagServer(t)
	var reads []TagRead
	var writes []TagWrite
	for i := range 60 {
		name := fmt.Sprintf("Arr%02d", i)
		must(t, ts.AddTag(name, cip.TypeDINT, 30))
		vs := make([]int64, 30)
		for k := range vs {
			vs[k] = int64(1000*i + k)
		}
		writes = append(writes, TagWrite{name, dint(t, vs...)})
		reads = append(reads, TagRead{name, 30})
	}
	must(t, ts.AddTag("Long", cip.TypeDINT, 500))
	reads = append(reads, TagRead{"Long", 500}, TagRead{"Absent", 1})
	ws, err := c.WriteTags(ctx, writes)
	if err != nil || strings.Contains(outcomes(ws), "not") || strings.Contains(outcomes(ws), "unknown") {
		t.Fatalf("%s %v", outcomes(ws), err)
	}
	rs, err := c.ReadTags(ctx, reads)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 60 {
		if rs[i].Err != nil || !bytes.Equal(rs[i].Value.Data, writes[i].Value.Data) {
			t.Fatalf("%s: %+v", rs[i].Tag, rs[i])
		}
	}
	if rs[60].Err != nil || len(rs[60].Value.Data) != 2000 || rs[61].Err == nil {
		t.Fatalf("%v %v", rs[60].Err, rs[61].Err)
	}
}

func TestPoll(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := &multiDoer{fakeDoer: fakeDoer{t: t}}
		m.answer = func(r cip.Request) cip.Response {
			return cip.Response{Service: r.Service, Data: []byte{0xC3, 0, 7, 0}}
		}
		c := testenv.Must(New(m))
		start := time.Now()
		var at []time.Duration
		var missed []int
		stop := errors.New("enough")
		err := c.Poll(t.Context(), time.Second, []TagRead{{"A", 1}}, func(r Round) error {
			at, missed = append(at, r.Time.Sub(start)), append(missed, r.Missed)
			switch len(at) {
			case 2:
				time.Sleep(2500 * time.Millisecond) // over the rounds at 2 and 3 s
				m.mspErr = ethernetip.ErrTimeout
			case 3:
				if !errors.Is(r.Err, ethernetip.ErrTimeout) {
					t.Errorf("round 3: %v", r.Err)
				}
				m.mspErr = nil
			case 4:
				if r.Err != nil || r.Results[0].Err != nil {
					t.Errorf("round 4: %+v", r)
				}
				return stop
			}
			return nil
		})
		if !errors.Is(err, stop) || fmt.Sprint(at) != "[0s 1s 4s 5s]" || fmt.Sprint(missed) != "[0 0 2 0]" {
			t.Fatalf("%v at %v missed %v", err, at, missed)
		}
		cctx, cancel := context.WithCancel(t.Context())
		n := 0
		err = c.Poll(cctx, time.Second, []TagRead{{"A", 1}}, func(Round) error { n++; cancel(); return nil })
		if !errors.Is(err, context.Canceled) || n != 1 {
			t.Fatalf("%v after %d", err, n)
		}
	})
	c := testenv.Must(New(&fakeDoer{t: t}))
	f := func(Round) error { return nil }
	for _, err := range []error{c.Poll(ctx, 0, []TagRead{{"A", 1}}, f), c.Poll(ctx, 1, nil, f), c.Poll(ctx, 1, []TagRead{{"A", 1}}, nil)} {
		if !errors.Is(err, ethernetip.ErrInvalidOption) {
			t.Errorf("%v", err)
		}
	}
}
