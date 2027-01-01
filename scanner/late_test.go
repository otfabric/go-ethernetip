// SPDX-License-Identifier: MIT

package scanner

import (
	"bytes"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/encap"
	"github.com/otfabric/go-ethernetip/implicit"
)

// L8: what the target still sends on the connection that timed out is no
// input of the one that Reconnect opened after it, however new its sequence
// numbers are: each Forward_Open has an ID and a triad of its own.
func TestLateInputOfTheConnectionBefore(t *testing.T) {
	var mu sync.Mutex
	var opens []cip.ForwardOpen
	f := newFakeTarget(t, func(fo cip.ForwardOpen) (cip.ForwardOpenReply, []encap.Item) {
		mu.Lock()
		defer mu.Unlock()
		opens = append(opens, fo)
		r := okReply(fo)
		if len(opens) > 1 {
			r.TOAPI = 1e6 // the second connection does not time out in this test
		}
		return r, []encap.Item{{Type: encap.ItemSockaddrOT, Data: encap.SockaddrOf(netip.MustParseAddrPort("127.0.0.1:9")).Encode()}}
	})
	s := newScanner(t, dial(t, f.ln.Addr().String()))
	st := &stateRec{}
	inputs := make(chan []byte, 10)
	cfg := expiring(5 * time.Millisecond)
	cfg.Reconnect = &Reconnect{MinDelay: time.Millisecond}
	cfg.OnState = st.on
	cfg.OnInput = func(b []byte, _ bool, _ uint64) { inputs <- bytes.Clone(b) }
	io, err := s.Open(ctxT(t), cfg)
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, 10*time.Second, "the connection opened again", func() bool { return st.count(ethernetip.StateConnected) == 2 })
	mu.Lock()
	first, second := opens[0], opens[len(opens)-1]
	n := len(opens)
	mu.Unlock()
	if n != 2 || first.TOConnID == second.TOConnID || first.Triad == second.Triad || io.Info().TOConnID != second.TOConnID {
		t.Fatalf("%d Forward_Opens, %s then %s with T->O ID %#x then %#x", n, first.Triad, second.Triad, first.TOConnID, second.TOConnID)
	}
	target, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(s.Endpoint().LocalAddr()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = target.Close() }()
	send := func(id, seq uint32, v byte) {
		p := implicit.AppendPayload(nil, 1, cfg.InputFormat, implicit.Payload{SeqCount: uint16(seq), Data: bytes.Repeat([]byte{v}, ioSize)})
		b, err := implicit.Message{ConnID: id, EncapSeq: seq, Payload: p}.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := target.Write(b); err != nil {
			t.Fatal(err)
		}
	}
	want := bytes.Repeat([]byte{0x22}, ioSize)
	send(first.TOConnID, 1000, 0xEE)
	send(second.TOConnID, 1, 0x22)
	// The endpoint takes the datagrams in their order: the late one was
	// there before the input.
	input := func() []byte {
		select {
		case d := <-inputs:
			return d
		case <-time.After(10 * time.Second):
			t.Fatalf("no input; %+v", io.Stats())
			return nil
		}
	}
	if got := input(); !bytes.Equal(got, want) {
		t.Fatalf("input % X, want the new connection's", got)
	}
	send(first.TOConnID, 1001, 0xEE)
	send(second.TOConnID, 2, 0x22)
	input()
	if got, _, _ := io.Input(); !bytes.Equal(got, want) || len(inputs) != 0 || io.Stats().Received != 2 {
		t.Errorf("input % X, %d more, %+v", got, len(inputs), io.Stats())
	}
}
