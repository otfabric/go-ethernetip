// SPDX-License-Identifier: MIT

package cip_test

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/internal/capture"
)

// Recordings that no terms allow to be committed (testdata/captures/README.md,
// "Not committed"), read when ETHERNETIP_LOCAL_CAPTURES names a directory
// with them. The generic tests of capture_test.go read them too.
func localRecording(t *testing.T, id string) capture.Recording {
	t.Helper()
	r, ok := capture.Get(recordings(t), id)
	if !ok {
		t.Skipf("%s is not committed: set %s to a directory that holds it", id, capture.LocalEnv)
	}
	return r
}

// The identities of the 1756-L61 and its EtherNet/IP module, read through
// Unconnected_Send and from the module. The serial numbers and the module's
// status are not compared: they say nothing about the library.
func TestLocalCaptureIdentity1756L61(t *testing.T) {
	r := localRecording(t, "malcolm-enip")
	for _, c := range []struct {
		frame int
		want  cip.Identity
	}{
		{13546, cip.Identity{
			VendorID: 1, DeviceType: cip.DeviceTypePLC, ProductCode: 54, Revision: cip.Revision{Major: 16, Minor: 20},
			Status: 0x3060, ProductName: "1756-L61/B LOGIX5561", State: 0xFF,
		}},
		{171545, cip.Identity{
			VendorID: 1, DeviceType: cip.DeviceTypeCommunicationsAdapter, ProductCode: 58, Revision: cip.Revision{Major: 4, Minor: 3},
			ProductName: "1756-ENBT/A", State: 0xFF,
		}},
	} {
		_, resp := exchange(t, r, c.frame)
		id, err := cip.DecodeIdentity(resp.Data)
		if id.SerialNumber == 0 {
			t.Errorf("frame %d: no serial number", c.frame)
		}
		id.SerialNumber = 0
		if c.want.Status == 0 {
			id.Status = 0
		}
		if err != nil || id != c.want {
			t.Errorf("frame %d:\n got %+v\nwant %+v (%v)", c.frame, id, c.want, err)
		}
	}
}

// The Large_Forward_Open of Wireshark issue 7819, against Wireshark's decode.
func TestLocalCaptureLargeForwardOpen(t *testing.T) {
	r := localRecording(t, "large-forward-open")
	_, m, ok := r.Frame(1)
	if !ok {
		t.Fatal("no frame 1")
	}
	e, err := capture.ParseExplicit(m.Data)
	if err != nil {
		t.Fatal(err)
	}
	req := decodeRequest(t, r, 1, e.CIP)
	if req.Service != cip.ServiceLargeForwardOpen {
		t.Fatalf("service %v", req.Service)
	}
	fo, err := cip.DecodeForwardOpen(req.Data, true)
	if err != nil {
		t.Fatal(err)
	}
	p := cip.NetworkParams{Type: cip.ConnectionMulticast, Priority: cip.PriorityScheduled, Size: 9}
	want := cip.ForwardOpen{
		PriorityTick: 10, TimeoutTicks: 240, OTConnID: 0x5539, Large: true,
		Triad: cip.Triad{Serial: 0x553E, VendorID: 0x4E04},
		OTRPI: 250_000, OTParams: p, TORPI: 1_000_000, TOParams: p,
		Transport: cip.TransportClass1Cyclic,
		Path: cip.Path{cip.KeySegment{}, f8(cip.ClassSegment(cip.ClassAssembly)), f8(cip.InstanceSegment(0x97)),
			f8(cip.ConnectionPointSegment(0x64)), f8(cip.ConnectionPointSegment(0x96))},
	}
	want.TOParams.Size = 1060
	if !reflect.DeepEqual(fo, want) {
		t.Errorf("Large_Forward_Open\n got %#v\nwant %#v", fo, want)
	}
	if b, err := fo.Encode(); err != nil || !bytes.Equal(b, req.Data) {
		t.Errorf("encodes to % x, %v", b, err)
	}
}
