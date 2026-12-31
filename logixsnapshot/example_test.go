// SPDX-License-Identifier: MIT

package logixsnapshot_test

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"time"

	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/client"
	"github.com/otfabric/go-ethernetip/logix"
	"github.com/otfabric/go-ethernetip/logixsnapshot"
	"github.com/otfabric/go-ethernetip/server"
)

// Two snapshots of a controller, here an emulated one, and what changed
// between them.
func Example() {
	ts := logix.NewTagServer()
	if err := ts.AddTag("LineSpeed", cip.TypeREAL); err != nil {
		log.Fatal(err)
	}
	if err := ts.AddTag("Parts", cip.TypeLINT); err != nil {
		log.Fatal(err)
	}
	srv, err := server.New(server.WithIOAddress("127.0.0.1:0"))
	if err != nil {
		log.Fatal(err)
	}
	ts.Attach(srv)
	if err := srv.Listen("127.0.0.1:0"); err != nil {
		log.Fatal(err)
	}
	go func() { _ = srv.Serve() }()
	defer func() { _ = srv.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := client.Dial(ctx, srv.Addr().String())
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = c.Close() }()

	take := func() *logixsnapshot.Snapshot {
		s, err := logixsnapshot.Take(ctx, c, logixsnapshot.Options{Tags: []string{"LineSpeed", "Parts"}})
		if err != nil {
			log.Fatal(err)
		}
		return s
	}
	var file bytes.Buffer
	if err := take().Write(&file); err != nil {
		log.Fatal(err)
	}
	parts, err := logix.Ints(cip.TypeLINT, 9007199254740993)
	if err != nil {
		log.Fatal(err)
	}
	if err := ts.Set("Parts", parts); err != nil {
		log.Fatal(err)
	}
	before, err := logixsnapshot.Parse(&file)
	if err != nil {
		log.Fatal(err)
	}
	r, err := logixsnapshot.Compare(before, take())
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("types", r.Schema, "values", r.Values)
	for _, t := range r.Tags {
		fmt.Println(t.Name, t.Outcome)
		for _, d := range t.Differences {
			fmt.Println(" ", d.Path, d.Before, "->", d.After)
		}
	}
	// Output:
	// types compatible values changed
	// LineSpeed equal
	// Parts changed
	//   Parts 0 -> 9007199254740993
}
