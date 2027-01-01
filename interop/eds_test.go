//go:build interop

// SPDX-License-Identifier: MIT

package interop

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"testing"

	"github.com/otfabric/go-ethernetip/eds"
)

// TestCpppoEDS parses the EDS that cpppo's generator writes for a fixture's
// input-only connection (the cpppo image's print-eds, harness v0.10.0) and
// checks it against the fixture: the identity, one Class 1 connection with
// path configuration, heartbeat and input assembly, and the input assembly.
// Formatting and parsing again must give the same text.
func TestCpppoEDS(t *testing.T) {
	requireAdapter(t, "cpppo")
	img := image("cpppo")
	for _, fixture := range []string{"opener-sample", "adapter"} {
		t.Run(fixture, func(t *testing.T) {
			t.Parallel()
			fx := edsFixture(t, img, fixture)
			text, err := dockerOut("run", "--rm", img, "print-eds", fixture)
			if err != nil {
				t.Fatal(err)
			}
			f, err := eds.ParseString(text)
			if err != nil {
				t.Fatalf("parse: %v\n%s", err, text)
			}

			d, err := f.Device()
			if err != nil {
				t.Fatal(err)
			}
			id := fx.Identity
			if int(d.VendorID) != id.VendorID || int(d.DeviceType) != id.DeviceType || int(d.ProductCode) != id.ProductCode ||
				d.Revision.String() != id.Revision || d.ProductName != id.ProductName {
				t.Errorf("device %+v, fixture %+v", d, id)
			}

			cfg, hb, in := fx.assembly("config"), fx.assembly("input-only"), fx.assembly("input")
			cs, err := f.Connections()
			if err != nil {
				t.Fatal(err)
			}
			if len(cs) != 1 {
				t.Fatalf("%d connections, want 1", len(cs))
			}
			c := cs[0]
			wantPath := fmt.Sprintf("[class 0x04] [instance %d] [point %d] [point %d]", cfg.Instance, hb.Instance, in.Instance)
			wantFormat := "Assem" + strconv.Itoa(in.Instance)
			if !slices.Equal(c.Classes(), []uint8{1}) || c.Path.String() != wantPath || c.OTSize != "0" ||
				c.TOSize != strconv.Itoa(in.Size) || c.TOFormat != wantFormat {
				t.Errorf("connection %+v, want class 1, path %s, O->T 0, T->O %d (%s)", c, wantPath, in.Size, wantFormat)
			}

			as, err := f.Assemblies()
			if err != nil {
				t.Fatal(err)
			}
			if len(as) != 1 || as[0].Number != in.Instance || as[0].Size != in.Size {
				t.Errorf("assemblies %+v, want Assem%d of %d octets", as, in.Instance, in.Size)
			}

			again, err := eds.ParseString(f.Format())
			if err != nil {
				t.Fatalf("parse of the formatted file: %v", err)
			}
			if again.Format() != f.Format() {
				t.Errorf("format, parse, format differs:\n%s\n---\n%s", f.Format(), again.Format())
			}
		})
	}
}

// edsDoc is the part of a fixture TestCpppoEDS checks.
type edsDoc struct {
	Identity struct {
		VendorID    int    `json:"vendorId"`
		DeviceType  int    `json:"deviceType"`
		ProductCode int    `json:"productCode"`
		Revision    string `json:"revision"`
		ProductName string `json:"productName"`
	} `json:"identity"`
	Assemblies []edsAssembly `json:"assemblies"`
}

type edsAssembly struct {
	Kind     string `json:"kind"`
	Instance int    `json:"instance"`
	Size     int    `json:"size"`
}

func (d edsDoc) assembly(kind string) edsAssembly {
	for _, a := range d.Assemblies {
		if a.Kind == kind {
			return a
		}
	}
	return edsAssembly{}
}

func edsFixture(t *testing.T, img, name string) edsDoc {
	t.Helper()
	out, err := dockerOut("run", "--rm", img, "print-fixture", name)
	if err != nil {
		t.Fatal(err)
	}
	var d edsDoc
	if err := json.Unmarshal([]byte(out), &d); err != nil {
		t.Fatal(err)
	}
	return d
}
