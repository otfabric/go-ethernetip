// SPDX-License-Identifier: MIT

package logixsim_test

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/client"
	"github.com/otfabric/go-ethernetip/internal/testenv"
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

// A client is told nothing about a write that was done: its answer is lost.
func ExampleController_Inject() {
	c, err := logixsim.New(load("../testdata/l5x/otfabric_demo_controller.L5X"))
	if err != nil {
		panic(err)
	}
	fault, err := c.Inject(logixsim.Fault{Kind: logixsim.FaultLostAnswer, Tag: "LineSpeed", Writes: true, Times: 1})
	if err != nil {
		panic(err)
	}
	srv, err := server.New(server.WithIOAddress("127.0.0.1:0"), server.WithIdentity(c.Identity()))
	if err != nil {
		panic(err)
	}
	c.Attach(srv)
	if err := srv.Listen("127.0.0.1:0"); err != nil {
		panic(err)
	}
	go func() { _ = srv.Serve() }()
	defer func() { _ = srv.Close() }()

	ctx := context.Background()
	cl, err := client.Dial(ctx, srv.Addr().String(), client.WithTimeout(200*time.Millisecond))
	if err != nil {
		panic(err)
	}
	defer func() { _ = cl.Close() }()
	x, _ := logix.Ints(cip.TypeDINT, 600)
	err = testenv.Must(logix.New(cl)).Write(ctx, "LineSpeed", x)
	v, _ := c.Tags().Get("LineSpeed")
	n, _ := v.Int(0)
	fmt.Println("the client says:", logix.OutcomeOf(err))
	fmt.Println("the tag is:", n, "after", fault.Hits(), "fault")
	// Output:
	// the client says: unknown
	// the tag is: 600 after 1 fault
}
