// SPDX-License-Identifier: MIT

package logixsim_test

import (
	"fmt"
	"os"
	"time"

	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/l5x"
	"github.com/otfabric/go-ethernetip/logix"
	"github.com/otfabric/go-ethernetip/logixsim"
	"github.com/otfabric/go-ethernetip/server"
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

func ExampleNew() {
	c, err := logixsim.New(load("../testdata/l5x/acd_controller_v34.L5X"))
	if err != nil {
		panic(err)
	}
	for _, f := range c.Report().Findings[:1] {
		fmt.Println(f.Kind, f.Name, f.Code+":", f.Msg)
	}
	srv, err := server.New(server.WithIdentity(c.Identity()))
	if err != nil {
		panic(err)
	}
	c.Attach(srv) // then srv.ListenAndServe
	// Output:
	// type UDT_Test no-layout: member TestULINT: no evidence for where a member of the type ULINT starts
}

func ExampleController_Play() {
	c, err := logixsim.New(load("../testdata/l5x/otfabric_demo_controller.L5X"))
	if err != nil {
		panic(err)
	}
	speed := func(v int64) []logix.TagWrite {
		x, _ := logix.Ints(cip.TypeDINT, v)
		return []logix.TagWrite{{Tag: "LineSpeed", Value: x}}
	}
	p, err := c.Play(logixsim.Scenario{Steps: []logixsim.Step{{At: time.Second, Set: speed(600)}, {At: time.Minute, Set: speed(0)}}})
	if err != nil {
		panic(err)
	}
	for range 3 {
		v, _ := c.Tags().Get("LineSpeed")
		n, _ := v.Int(0)
		fmt.Println(p.Now(), n)
		if err := p.Advance(30 * time.Second); err != nil { // no waiting
			panic(err)
		}
	}
	// Output:
	// 0s 1200
	// 30s 600
	// 1m0s 0
}
