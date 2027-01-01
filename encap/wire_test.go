// SPDX-License-Identifier: MIT

package encap_test

import (
	"testing"

	"github.com/otfabric/go-ethernetip/encap"
)

// The numbers on the wire: a client and a server of this module would agree
// on a wrong one.
func TestWireNumbers(t *testing.T) {
	for _, tc := range []struct {
		name      string
		got, want uint32
	}{
		{"TCPPort", encap.TCPPort, 44818},
		{"IOPort", encap.IOPort, 2222},
		{"SecurePort", encap.SecurePort, 2221},
		{"CommandUnRegisterSession", uint32(encap.CommandUnRegisterSession), 0x66},
		{"CommandSendUnitData", uint32(encap.CommandSendUnitData), 0x70},
		{"CommandIndicateStatus", uint32(encap.CommandIndicateStatus), 0x72},
		{"CommandCancel", uint32(encap.CommandCancel), 0x73},
		{"StatusInvalidCommand", uint32(encap.StatusInvalidCommand), 1},
		{"StatusInsufficientMemory", uint32(encap.StatusInsufficientMemory), 2},
		{"StatusIncorrectData", uint32(encap.StatusIncorrectData), 3},
		{"StatusInvalidSessionHandle", uint32(encap.StatusInvalidSessionHandle), 0x64},
		{"StatusInvalidLength", uint32(encap.StatusInvalidLength), 0x65},
		{"StatusUnsupportedProtocol", uint32(encap.StatusUnsupportedProtocol), 0x69},
		{"ItemSockaddrOT", uint32(encap.ItemSockaddrOT), 0x8000},
		{"ItemSockaddrTO", uint32(encap.ItemSockaddrTO), 0x8001},
		{"ItemSequencedAddress", uint32(encap.ItemSequencedAddress), 0x8002},
	} {
		if tc.got != tc.want {
			t.Errorf("%s is 0x%X, want 0x%X", tc.name, tc.got, tc.want)
		}
	}
}

// A service without a name has the name "", and one of 16 octets has all.
func TestServiceNameEnds(t *testing.T) {
	for _, name := range []string{"", "N", "ABCDEFGHIJKLMNOP"} {
		b, err := encap.ServiceItem{Name: name}.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if s, err := encap.DecodeServiceItem(b); err != nil || s.Name != name {
			t.Errorf("%q became %q, %v", name, s.Name, err)
		}
	}
}
