// SPDX-License-Identifier: MIT

package encap_test

import (
	"bytes"
	"testing"

	"github.com/otfabric/go-ethernetip/encap"
)

// An item, and the data of a packet from a stream, alias a buffer: an append
// to one does not write into what is behind it there.
func TestAppendToAResultKeepsTheBuffer(t *testing.T) {
	b := unhex(t, "0300 A100 0400 01000000 B100 0200 0102 B200 0100 03 FFFF")
	want := bytes.Clone(b)
	items, err := encap.DecodeCPF(b[:len(b)-2])
	if err != nil || len(items) != 3 {
		t.Fatalf("%+v, %v", items, err)
	}
	for _, it := range items {
		_ = append(it.Data, 0xEE, 0xEE)
	}
	if !bytes.Equal(b, want) {
		t.Errorf("an append to an item made % X of % X", b, want)
	}

	one, err := encap.Packet{Header: encap.Header{Command: encap.CommandNOP}, Data: []byte{1, 2}}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	buf := bytes.Repeat([]byte{0xFF}, 64)
	p, got, err := encap.ReadPacket(bytes.NewReader(one), buf, 0)
	if err != nil || &got[0] != &buf[0] {
		t.Fatalf("%v, another buffer: %t", err, &got[0] != &buf[0])
	}
	_ = append(p.Data, 0xEE)
	if i := encap.HeaderSize + len(p.Data); buf[i] != 0xFF {
		t.Errorf("an append to the data wrote 0x%02X behind it", buf[i])
	}
}
