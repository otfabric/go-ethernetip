//go:build interop

// SPDX-License-Identifier: MIT

package interop

import (
	"strings"
	"testing"
	"time"
)

// TestGoScannerToReferenceTargets runs go-ethernetip's I/O originator against the
// reference servers, beside OpENer, that serve Class 1 I/O: gologix and cB-Sigma enip,
// two more implementations of a target that share no code with OpENer or each other.
func TestGoScannerToReferenceTargets(t *testing.T) {
	const (
		dir       = "go->ref"
		exclusive = "Class 1 I/O, exclusive owner, point-to-point"
		inputOnly = "Class 1 I/O, input only (heartbeat O->T)"
		large     = "Large_Forward_Open"
		size      = "Forward_Open refusal (connection size)"
	)
	for _, ref := range []struct {
		name, fixture, config string
		echoes                bool
		note                  string
	}{
		{"gologix", "adapter", "151", true, "opened, closed and opened again with other data"},
		// Its fixture has no configuration assembly. enip gives an application no call
		// for what it consumes, so that its adapter cannot send the data back.
		{"cbsigma", "logix", "0", false, "opened, closed and opened again; the data that it consumes is not compared (enip has no call for it), only that it keeps the connection, which it ends without O->T packets"},
	} {
		t.Run(ref.name, func(t *testing.T) {
			t.Parallel()
			requireAdapter(t, ref.name)
			img := image(ref.name)
			c := capabilities(t, img)
			if !c.ServerFeatures["class1"] {
				t.Fatalf("declares no class1: %v", c.ServerFeatures)
			}
			host := startServer(t, img, nil, "server", "--fixture", "/fixtures/"+ref.fixture+"/fixture.json").ip
			open := func(t *testing.T, output, outSize, inSize string, more ...string) result {
				return nodeClient(t, "io", append([]string{"--host", host, "--config", ref.config, "--output", output, "--input", "100",
					"--output-size", outSize, "--input-size", inSize, "--rpi-ms", "20", "--duration-ms", "1500"}, more...)...)
			}
			step := func(feature, note string, run func(t *testing.T)) {
				t.Run(strings.ReplaceAll(feature, " ", "_"), func(t *testing.T) {
					record(t, feature, dir, ref.name, note)
					run(t)
				})
			}
			refused := func(t *testing.T, r result, extended float64) {
				t.Helper()
				fo := r.obj("forwardOpen")
				ext, _ := fo["extendedStatus"].([]any)
				if fo.num("status") != 1 || len(ext) == 0 || ext[0].(float64) != extended {
					t.Fatalf("want 0x01 / 0x%04X: %v", int(extended), r)
				}
			}

			// exchange opens an exclusive owner for 75 RPIs; the connection times out
			// after 4 without a packet, in either direction.
			exchange := func(t *testing.T, octet string, more ...string) {
				t.Helper()
				out := strings.Repeat(octet, 32)
				want := out
				if !ref.echoes {
					want = strings.Repeat("00", 32)
				}
				r := open(t, "150", "32", "32", append([]string{"--output-data", out}, more...)...)
				checkIO(t, r, want)
				if r.num("received") < 50 {
					t.Fatalf("%v datagrams of about 75: %v", r.num("received"), r)
				}
			}
			// Twice: the second time shows that the first connection was closed, and that
			// its data is not what comes back.
			step(exclusive, ref.note, func(t *testing.T) {
				exchange(t, "c5")
				exchange(t, "3a")
			})
			if c.ServerFeatures["inputOnly"] {
				step(inputOnly, "", func(t *testing.T) {
					r := open(t, "152", "0", "32")
					fo, fc := r.obj("forwardOpen"), r.obj("forwardClose")
					timedOut, _ := r["timedOut"].(bool)
					if !r.ok() || fo.num("status") != 0 || r.num("received") < 10 || timedOut || fc.num("status") != 0 {
						t.Fatalf("%v", r)
					}
				})
			} else {
				notApplicable(inputOnly, dir, ref.name, "the server declares no inputOnly")
			}
			switch ref.name {
			case "gologix":
				// It accepts a Large_Forward_Open and then produces nothing. That is
				// its limitation; what counts here is that a target which says yes
				// and stays silent ends as a timeout, not as a working connection.
				t.Run("SilentAfterLargeForwardOpen", func(t *testing.T) {
					r := open(t, "150", "32", "32", "--large")
					timedOut, _ := r["timedOut"].(bool)
					if r.obj("forwardOpen").num("status") != 0 || r.num("received") != 0 || !timedOut {
						t.Fatalf("%v", r)
					}
				})
				notApplicable(large, dir, ref.name, "reference limitation: gologix accepts it and produces no data")
				notApplicable(size, dir, ref.name, "reference limitation: gologix does not check the sizes")
			case "cbsigma":
				step(large, "", func(t *testing.T) { exchange(t, "5c", "--large") })
				step(size, "O->T and T->O, each one octet short", func(t *testing.T) {
					refused(t, open(t, "150", "31", "32"), 0x0127)
					refused(t, open(t, "150", "32", "31"), 0x0128)
				})
			}
		})
	}
}

// TestListenOnlyOfReferenceToGo has EEIP.NET listen to the multicast production of
// go-ethernetip's target while another originator, EEIP.NET too, owns the output.
func TestListenOnlyOfReferenceToGo(t *testing.T) {
	const name = "eeip"
	requireAdapter(t, name)
	t.Parallel()
	img := image(name)
	if c := capabilities(t, img); !c.ClientFeatures["listenOnly"] || !c.ClientFeatures["multicast"] {
		t.Fatalf("%s declares %v", name, c.ClientFeatures)
	}
	host := startNode(t, img, "adapter").ip
	listen := func(duration string) result {
		return client(t, img, "io", "--host", host, "--config", "151", "--output", "153", "--input", "100",
			"--output-size", "0", "--input-size", "32", "--rpi-ms", "50", "--duration-ms", duration, "--multicast")
	}
	t.Run("WithoutOwner", func(t *testing.T) {
		record(t, "Forward_Open refusal (listen-only without owner)", "ref->go", name, "")
		r := listen("200")
		fo := r.obj("forwardOpen")
		if ext, _ := fo["extendedStatus"].([]any); !r.ok() || fo.num("status") != 1 || len(ext) == 0 || ext[0].(float64) != 0x0119 {
			t.Fatalf("%v", r)
		}
	})
	t.Run("NextToItsOwner", func(t *testing.T) {
		record(t, "Class 1 I/O, listen-only (multicast, next to its owner)", "ref->go", name, "the owner is another EEIP.NET process; both have the data that the owner sends, echoed by the target")
		out := strings.Repeat("d4", 32)
		owner := make(chan result, 1)
		go func() {
			r := result{}
			defer func() { owner <- r }() // also when client ends this goroutine
			r = client(t, img, "io", "--host", host, "--config", "151", "--output", "150", "--input", "100",
				"--output-size", "32", "--input-size", "32", "--rpi-ms", "50", "--duration-ms", "12000", "--output-data", out, "--multicast")
		}()
		var r result
		for end := time.Now().Add(8 * time.Second); ; time.Sleep(300 * time.Millisecond) {
			if r = listen("1500"); r.num("received") >= 10 || time.Now().After(end) {
				break // before, the owner was not there
			}
		}
		if !r.ok() || r.obj("forwardOpen").num("status") != 0 || r.num("received") < 10 || r.str("lastInput") != out {
			t.Errorf("listen-only: %v", r)
		}
		if to, _ := r["timedOut"].(bool); to {
			t.Errorf("listen-only timed out: %v", r)
		}
		if fc := r.obj("forwardClose"); fc.num("status") != 0 || fc["error"] != nil {
			t.Errorf("Forward_Close of the listener: %v", r)
		}
		checkIO(t, <-owner, out) // closing the listener did not end it
	})
}
