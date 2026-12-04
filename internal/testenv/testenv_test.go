// SPDX-License-Identifier: MIT

package testenv

import (
	"strconv"
	"strings"
	"testing"
)

type recorder struct{ fatal, skip string }

func (r *recorder) Helper()                        {}
func (r *recorder) Fatalf(format string, _ ...any) { r.fatal = format }
func (r *recorder) Skipf(_ string, args ...any)    { r.skip = args[0].(string) }

func TestMulticastSkipsByDefault(t *testing.T) {
	t.Setenv("ETHERNETIP_REQUIRE_MULTICAST", "")
	var r recorder
	Multicast(&r, "no route: %v", 1)
	if r.fatal != "" || !strings.Contains(r.skip, "no route: 1") {
		t.Fatalf("%+v", r)
	}
}

func TestMulticastFailsWhenRequired(t *testing.T) {
	t.Setenv("ETHERNETIP_REQUIRE_MULTICAST", "1")
	var r recorder
	Multicast(&r, "no route")
	if r.fatal == "" || r.skip != "" {
		t.Fatalf("%+v", r)
	}
}

// TestExplicitPort: the attempts alternate an ephemeral TCP port, a free
// UDP number and a random number in [20000, 60000).
func TestExplicitPort(t *testing.T) {
	for i := 0; i < 6; i++ {
		p, err := ExplicitPort(i)
		if err != nil {
			t.Fatal(err)
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case i%3 == 0 && n != 0:
			t.Errorf("attempt %d: %d, want 0", i, n)
		case i%3 == 1 && (n <= 0 || n > 65535):
			t.Errorf("attempt %d: %d, want a UDP port", i, n)
		case i%3 == 2 && (n < 20000 || n >= 60000):
			t.Errorf("attempt %d: %d, want [20000, 60000)", i, n)
		}
	}
}
