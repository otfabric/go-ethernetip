// SPDX-License-Identifier: MIT

// Package exchange is a target and an originator that use what the library
// puts on the wire. The test of package previous compiles it twice: with this
// commit, and with the last released version of the library. So it can only
// use what that version has.
package exchange

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/client"
	"github.com/otfabric/go-ethernetip/logix"
	"github.com/otfabric/go-ethernetip/scanner"
	"github.com/otfabric/go-ethernetip/server"
)

const (
	config, output, input = 151, 150, 100 // assemblies
	size                  = 32            // octets of an assembly
)

// motor is the Go type of the tag Motors[i].
type motor struct {
	Speed   float32
	Count   [4]int32
	Running bool
}

var motorTemplate = logix.Template{
	ID: 0x123, Name: "Motor", Handle: 0xBEEF, Size: 4 + 16 + 4,
	Members: []logix.Member{
		{Name: "Speed", Type: logix.NewAtomicType(cip.TypeREAL, 0, 0), Offset: 0},
		{Name: "Count", Type: logix.NewAtomicType(cip.TypeDINT, 1, 0), Info: 4, Offset: 4},
		{Name: "ZZZZZZZZZZMotor0", Type: logix.NewAtomicType(cip.TypeSINT, 0, 0), Offset: 20},
		{Name: "Running", Type: logix.NewAtomicType(cip.TypeBOOL, 0, 0), Info: 0, Offset: 20},
	},
}

// Serve starts a target on a local port. What an originator writes to the
// output assembly in run mode comes back in the input assembly.
func Serve() (*server.Server, error) {
	s, err := server.New(server.WithIOAddress("127.0.0.1:0"))
	if err != nil {
		return nil, err
	}
	out, err := s.AddAssembly(output, server.AssemblyOutput, size)
	if err != nil {
		return nil, err
	}
	in, err := s.AddAssembly(input, server.AssemblyInput, size)
	if err != nil {
		return nil, err
	}
	if _, err := s.AddAssembly(config, server.AssemblyConfig, 0); err != nil {
		return nil, err
	}
	out.OnWrite(func(data []byte, run bool) {
		if run {
			_ = in.SetData(data)
		}
	})

	ts := logix.NewTagServer(logix.WithProgramName("exchange"))
	if err := errors.Join(
		ts.AddTemplate(motorTemplate),
		ts.AddTag("Count", cip.TypeDINT),
		ts.AddTag("Big", cip.TypeINT, 1000),
		ts.AddTag("Bits", cip.TypeBOOL, 64),
		ts.AddTag("Program:Main.Local", cip.TypeLREAL),
		ts.AddStructTag("Motors", motorTemplate.ID, 2),
		ts.AddStructTag("Text", logix.StringTemplate().ID),
	); err != nil {
		return nil, err
	}
	ts.Attach(s)
	if err := s.Listen("127.0.0.1:0"); err != nil {
		return nil, err
	}
	go func() { _ = s.Serve() }()
	return s, nil
}

// step is one part of what Check does.
type step struct {
	name string
	do   func(context.Context, *client.Client) error
}

// Check uses the target of Serve at addr, and reports every step that gives
// another result than the one that this package expects.
func Check(ctx context.Context, addr string) error {
	var errs []error
	for _, s := range []step{
		{"identity", identity},
		{"attributes", attributes},
		{"Multiple Service Packet", several},
		{"Class 3", classThree},
		{"I/O", ioConnection},
		{"tags over UCMM", func(ctx context.Context, c *client.Client) error { return tags(ctx, c) }},
		{"tags over a large connection", largeTags},
		{"tag list", tagList},
		{"refusals", refusals},
	} {
		if err := func() error {
			c, err := client.Dial(ctx, addr)
			if err != nil {
				return err
			}
			defer func() { _ = c.Close() }()
			return s.do(ctx, c)
		}(); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", s.name, err))
		}
	}
	return errors.Join(errs...)
}

func identity(ctx context.Context, c *client.Client) error {
	id, err := c.Identity(ctx)
	if err != nil {
		return err
	}
	li, err := c.ListIdentity(ctx)
	if err != nil {
		return err
	}
	if id.ProductName == "" || li.ProductName != id.ProductName || li.SerialNumber != id.SerialNumber {
		return fmt.Errorf("%+v and %+v", id, li.Identity)
	}
	svcs, err := c.ListServices(ctx)
	if err == nil && len(svcs) != 1 {
		err = fmt.Errorf("%d services", len(svcs))
	}
	return err
}

func attributes(ctx context.Context, c *client.Client) error {
	want := bytes.Repeat([]byte{0x5A}, size)
	if err := c.SetAttributeSingle(ctx, cip.ClassAssembly, output, 3, want); err != nil {
		return err
	}
	got, err := c.GetAttributeSingle(ctx, cip.ClassAssembly, output, 3)
	return same(got, want, err)
}

func several(ctx context.Context, c *client.Client) error {
	r, err := c.MultipleService(ctx, []cip.Request{
		{Service: cip.ServiceGetAttributeSingle, Path: cip.AttributePath(cip.ClassIdentity, 1, 1)},
		{Service: cip.ServiceGetAttributeSingle, Path: cip.AttributePath(cip.ClassIdentity, 1, 99)},
	})
	if err != nil {
		return err
	}
	if len(r) != 2 || r[0].Status != cip.StatusSuccess || len(r[0].Data) != 2 || r[1].Status != cip.StatusAttributeNotSupported {
		return fmt.Errorf("%+v", r)
	}
	return nil
}

func classThree(ctx context.Context, c *client.Client) error {
	cn, err := c.OpenConnection(ctx, client.ConnectionOptions{})
	if err != nil {
		return err
	}
	for range 3 {
		if _, err := cn.GetAttributeSingle(ctx, cip.ClassIdentity, 1, 7); err != nil {
			return err
		}
	}
	return cn.Close()
}

// ioConnection is an exclusive owner whose output comes back as input.
func ioConnection(ctx context.Context, c *client.Client) error {
	s, err := scanner.New(c, scanner.WithLocalAddr("127.0.0.1:0"))
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()
	io, err := s.Open(ctx, scanner.IOConfig{ConfigInstance: config, OutputInstance: output, InputInstance: input,
		OutputSize: size, InputSize: size, RPI: 10 * time.Millisecond})
	if err != nil {
		return err
	}
	for v := byte(1); v <= 3; v++ {
		want := bytes.Repeat([]byte{v}, size)
		if err := io.SetOutput(want); err != nil {
			return err
		}
		if err := until(ctx, func() bool { in, _, _ := io.Input(); return bytes.Equal(in, want) }); err != nil {
			in, _, _ := io.Input()
			return fmt.Errorf("output %d did not come back: input % X, state %v: %w", v, in, io.State(), err)
		}
	}
	return io.Close()
}

func largeTags(ctx context.Context, c *client.Client) error {
	cn, err := c.OpenConnection(ctx, client.ConnectionOptions{Large: true})
	if err != nil {
		return err
	}
	return errors.Join(tags(ctx, cn), cn.Close())
}

func tags(ctx context.Context, d client.Doer) error {
	lc, err := logix.New(d)
	if err != nil {
		return err
	}
	vs := make([]int64, 1000) // more than one reply over UCMM
	for i := range vs {
		vs[i] = int64(i - 500)
	}
	big, err := logix.Ints(cip.TypeINT, vs...)
	if err != nil {
		return err
	}
	if err := lc.Write(ctx, "Big", big); err != nil {
		return err
	}
	got, err := lc.Read(ctx, "Big", len(vs))
	if err != nil {
		return err
	}
	for i := range vs {
		if v, err := got.Int(i); err != nil || v != vs[i] {
			return fmt.Errorf("tag Big[%d] = %d, %v", i, v, err)
		}
	}
	if err := lc.WriteBit(ctx, "Count.5", 4, true); err != nil {
		return err
	}
	local, err := logix.Floats(cip.TypeLREAL, -2.5)
	if err != nil {
		return err
	}
	if err := lc.Write(ctx, "Program:Main.Local", local); err != nil {
		return err
	}
	rs, err := lc.ReadMany(ctx, []string{"Count", "Program:Main.Local", "Missing"})
	if err != nil {
		return err
	}
	if len(rs) != 3 || rs[0].Err != nil || rs[1].Err != nil || rs[2].Err == nil {
		return fmt.Errorf("the results of ReadMany: %+v", rs)
	}
	count, err := rs[0].Value.Int(0)
	f, err2 := rs[1].Value.Float(0)
	if err = errors.Join(err, err2); err != nil || count != 1<<5 || f != -2.5 {
		return fmt.Errorf("tag Count %d, Program:Main.Local %v, %v", count, f, err)
	}

	text, err := logix.Strings("a text")
	if err != nil {
		return err
	}
	if err := lc.Write(ctx, "Text", text); err != nil {
		return err
	}
	if got, err = lc.Read(ctx, "Text", 1); err != nil {
		return err
	}
	if v, err := got.Text(0); err != nil || v != "a text" {
		return fmt.Errorf("tag Text = %q, %v", v, err)
	}

	m, err := logix.Bind[motor](ctx, lc, "Motors[1]")
	if err != nil {
		return err
	}
	want := motor{Speed: 1.5, Count: [4]int32{1, -2, 3, -4}, Running: true}
	if err := m.Write(ctx, want); err != nil {
		return err
	}
	if v, err := m.Read(ctx); err != nil || v != want {
		return fmt.Errorf("tag Motors[1] = %+v, %v", v, err)
	}
	return nil
}

func tagList(ctx context.Context, c *client.Client) error {
	lc, err := logix.New(c)
	if err != nil {
		return err
	}
	ts, err := lc.Browse(ctx)
	if err != nil {
		return err
	}
	names := map[string]bool{}
	for _, t := range ts {
		names[t.Name] = true
	}
	for _, n := range []string{"Count", "Big", "Bits", "Motors", "Text", "Program:Main.Local"} {
		if !names[n] {
			return fmt.Errorf("no %s in %v", n, names)
		}
	}
	return nil
}

// refusals: the status of a refusal arrives as the error that stands for it.
func refusals(ctx context.Context, c *client.Client) error {
	_, err := c.GetAttributeSingle(ctx, cip.Class(0x300), 1, 1)
	if se := (*ethernetip.CIPError)(nil); !errors.As(err, &se) {
		return fmt.Errorf("an unknown class: %w", err)
	}
	lc, err := logix.New(c)
	if err != nil {
		return err
	}
	v, err := logix.Floats(cip.TypeREAL, 1)
	if err != nil {
		return err
	}
	if err := lc.Write(ctx, "Count", v); err == nil {
		return errors.New("a REAL was written to a DINT")
	}
	return nil
}

func same(got, want []byte, err error) error {
	if err == nil && !bytes.Equal(got, want) {
		err = fmt.Errorf("% X, want % X", got, want)
	}
	return err
}

func until(ctx context.Context, ok func() bool) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	for !ok() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Millisecond):
		}
	}
	return nil
}
