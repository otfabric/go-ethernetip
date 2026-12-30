// SPDX-License-Identifier: MIT

package l5x_test

import (
	"fmt"
	"os"

	"github.com/otfabric/go-ethernetip/l5x"
)

func ExampleParse() {
	f, err := os.Open("../testdata/l5x/otfabric_demo_controller.L5X")
	if err != nil {
		panic(err)
	}
	defer func() { _ = f.Close() }()
	p, err := l5x.Parse(f)
	if err != nil {
		panic(err)
	}
	fmt.Println(p.Controller.Name, p.Controller.Processor, p.Controller.Revision, p.Complete())
	for _, t := range p.Tags {
		if n, ok := t.Value.Int(); ok {
			fmt.Println(t.Name, t.Type, t.Access, n)
		}
	}
	// Output:
	// OTF_Demo 1756-L85E 35.11 true
	// LineSpeed DINT Read/Write 1200
	// MaxSpeed DINT Read/Write 3000
	// Produced DINT Read Only 815
	// Secret DINT None 42
}

// A name is followed through its aliases to the storage it stands for, with
// the access that is left on the way.
func ExampleProject_Lookup() {
	f, err := os.Open("../testdata/l5x/otfabric_demo_controller.L5X")
	if err != nil {
		panic(err)
	}
	defer func() { _ = f.Close() }()
	p, err := l5x.Parse(f)
	if err != nil {
		panic(err)
	}
	for _, name := range []string{"PumpSpeed", "PumpFaulted", "Pump"} {
		r, err := p.Lookup("", name)
		if err != nil {
			panic(err)
		}
		fmt.Println(name, "is", r.Name(), r.Type, r.Access, "as a whole:", r.Whole, "writable:", r.Writable())
	}
	// Output:
	// PumpSpeed is Pump.Speed DINT Read/Write as a whole: Read/Write writable: true
	// PumpFaulted is Pump.Faulted BOOL Read Only as a whole: Read Only writable: false
	// Pump is Pump Motor Read/Write as a whole: Read Only writable: false
}
