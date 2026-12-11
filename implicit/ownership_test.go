// SPDX-License-Identifier: MIT

package implicit

import (
	"testing"
	"time"

	"github.com/otfabric/go-ethernetip/internal/testenv"
)

// TestOnDataBorrowed (SAFE-R02): the data OnData gets is borrowed for the
// call. An OnData that writes into it during the call changes nothing the
// connection delivers next: every delivery is exactly the data of its own
// datagram. (Writing into it after the call returned is a data race, which
// the race detector reports: the connection reuses the buffer.)
func TestOnDataBorrowed(t *testing.T) {
	e := listen(t)
	p := newPeer(t, e.LocalAddr())
	got := make(chan []byte, 16)
	open(t, e, Config{Class: 1, ConsumedID: 0x70, ConsumeFormat: FormatModeless, ConsumeSize: 4, Timeout: time.Second,
		OnData: func(b []byte, _ bool, _ uint64) {
			c := append([]byte(nil), b...)
			for i := range b {
				b[i] = 0xFF // scribbled on during the call
			}
			got <- c
		}})
	const rounds = 8
	for i := range rounds {
		v := byte(i + 1)
		p.send(0x70, uint32(i+1), []byte{v, 0, v, v + 1, v + 2, v + 3})
		var b []byte
		select {
		case b = <-got:
		case <-time.After(testenv.LeakWait):
			t.Fatalf("round %d: OnData not called", i)
		}
		if want := []byte{v, v + 1, v + 2, v + 3}; string(b) != string(want) {
			t.Fatalf("round %d: OnData got %x, want %x", i, b, want)
		}
	}
}

// TestSetProducedCopies (SAFE-R02): SetProduced copies its data: the caller
// may reuse its slice at once, and the next production sends what it gave.
func TestSetProducedCopies(t *testing.T) {
	e := listen(t)
	p := newPeer(t, e.LocalAddr())
	c := open(t, e, Config{Class: 1, ProducedID: 0x71, Destination: p.addr(), ProduceRPI: time.Hour,
		ProduceFormat: FormatHeader32, ProduceSize: 2})
	p.recv() // the first production, before SetProduced
	src := []byte{5, 6}
	if err := c.SetProduced(src, true); err != nil {
		t.Fatal(err)
	}
	src[0], src[1] = 0xFF, 0xFF
	c.Trigger()
	m := p.recv()
	if pl, err := SplitPayload(m.Payload, 1, FormatHeader32); err != nil || string(pl.Data) != "\x05\x06" {
		t.Fatalf("datagram after the caller reused its slice: %+v %v", pl, err)
	}
}
