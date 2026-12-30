// SPDX-License-Identifier: MIT

package logixproject_test

import (
	"fmt"
	"os"

	"github.com/otfabric/go-ethernetip/l5x"
	"github.com/otfabric/go-ethernetip/logixproject"
)

func load(name string) *l5x.Project {
	f, err := os.Open(name)
	if err != nil {
		panic(err)
	}
	defer func() { _ = f.Close() }()
	p, err := l5x.Parse(f)
	if err != nil {
		panic(err)
	}
	return p
}

func ExampleCompare() {
	required := load("../testdata/l5x/otfabric_demo_controller.L5X")
	actual := load("../testdata/l5x/ra_logix_cicd_controller_v36.L5X")
	r := logixproject.Compare(required, actual)
	fmt.Println(r.Outcome)
	d, _ := r.Declaration(logixproject.DeclaredTag, "LineSpeed")
	for _, x := range d.Reasons {
		fmt.Println(d.Name, x.Outcome, x.Code+":", x.Msg)
	}
	// Output:
	// incompatible
	// LineSpeed incompatible missing: not in the other project
}

func ExampleFingerprintSelection() {
	p := load("../testdata/l5x/otfabric_demo_controller.L5X")
	s, err := logixproject.FingerprintSelection(p, []string{"LineSpeed", "Program:Main.Step"})
	if err != nil {
		panic(err)
	}
	fmt.Println(s[:5], len(s))
	fmt.Println(s != logixproject.Fingerprint(p))
	// Output:
	// l5x1: 69
	// true
}
