// SPDX-License-Identifier: MIT

package encap_test

import (
	"bytes"
	"testing"

	"github.com/otfabric/go-ethernetip/encap"
)

// The fixed items: each decoder either refuses the octets or gives a value
// that encodes to an equal one.
func FuzzDecodeItems(f *testing.F) {
	svc, err := encap.ServiceItem{Version: 1, Capabilities: 0x120, Name: "Communications"}.Encode()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(svc)
	f.Add(encap.Register{ProtocolVersion: 1}.Encode())
	f.Add(encap.SequencedAddress{ConnID: 1, Sequence: 2}.Encode())
	f.Add(encap.ConnectedAddress(3).Data)
	f.Add(encap.Sockaddr{Family: encap.AFInet, Port: 2222, Addr: [4]byte{192, 0, 2, 1}}.Encode())
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		in := bytes.Clone(b)
		if v, err := encap.DecodeServiceItem(b); err == nil {
			enc, err := v.Encode()
			if w, err2 := encap.DecodeServiceItem(enc); err != nil || err2 != nil || v != w {
				t.Fatalf("service %+v became %+v, %v, %v", v, w, err, err2)
			}
		}
		if v, err := encap.DecodeRegister(b); err == nil && !bytes.Equal(v.Encode(), b[:4]) {
			t.Fatalf("register %+v of % X", v, b)
		}
		if v, err := encap.DecodeSequencedAddress(b); err == nil && !bytes.Equal(v.Encode(), b) {
			t.Fatalf("sequenced address %+v of % X", v, b)
		}
		if id, err := encap.DecodeConnectedAddress(encap.Item{Type: encap.ItemConnectedAddress, Data: b}); err == nil && !bytes.Equal(encap.ConnectedAddress(id).Data, b) {
			t.Fatalf("connected address %d of % X", id, b)
		}
		if v, err := encap.DecodeSockaddr(b); err == nil {
			if !bytes.Equal(v.Encode()[:8], b[:8]) || !v.AddrPort().IsValid() {
				t.Fatalf("sockaddr %+v of % X", v, b)
			}
		}
		if !bytes.Equal(in, b) {
			t.Fatal("a decoder changed its input")
		}
	})
}
