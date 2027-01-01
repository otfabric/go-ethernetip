// SPDX-License-Identifier: MIT

package scanner

import (
	"bytes"
	"testing"
	"time"
)

// TestInputOwned (SAFE-R02): Input returns a copy that belongs to the
// caller. Writing into it changes neither the next Input nor what the
// connection delivers.
func TestInputOwned(t *testing.T) {
	a := startAdapter(t, "127.0.0.1:0")
	s := newScanner(t, dial(t, a.addr))
	ctx := ctxT(t)
	cfg := owner(5 * time.Millisecond)
	cfg.ConfigInstance, cfg.OutputInstance, cfg.OutputSize = 0, asmInputOnly, 0
	io, err := s.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = io.Shutdown(ctx) }()
	want := []byte{5, 6, 7, 8, 9, 10, 11, 12}
	_ = a.in.SetData(want)
	eventually(t, 3*time.Second, "input", func() bool { in, _, _ := io.Input(); return bytes.Equal(in, want) })
	in, _, _ := io.Input()
	for i := range in {
		in[i] = 0xFF
	}
	if again, _, _ := io.Input(); !bytes.Equal(again, want) {
		t.Fatalf("Input after the caller wrote into its copy = %x, want %x", again, want)
	}
}

// TestOnInputBorrowed (SAFE-R02): the data OnInput gets is borrowed for the
// call. An OnInput that writes into it during the call changes neither
// Input nor the data of later calls.
func TestOnInputBorrowed(t *testing.T) {
	a := startAdapter(t, "127.0.0.1:0")
	s := newScanner(t, dial(t, a.addr))
	ctx := ctxT(t)
	got := make(chan []byte, 64)
	cfg := owner(5 * time.Millisecond)
	cfg.ConfigInstance, cfg.OutputInstance, cfg.OutputSize = 0, asmInputOnly, 0
	cfg.OnInput = func(data []byte, _ bool, _ uint64) {
		c := append([]byte(nil), data...)
		for i := range data {
			data[i] = 0xFF
		}
		select {
		case got <- c:
		default:
		}
	}
	io, err := s.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = io.Shutdown(ctx) }()
	for _, v := range []byte{1, 2, 3} {
		want := bytes.Repeat([]byte{v}, ioSize)
		_ = a.in.SetData(want)
		eventually(t, 3*time.Second, "input", func() bool {
			for {
				select {
				case b := <-got:
					if bytes.Equal(b, want) {
						return true
					}
				default:
					return false
				}
			}
		})
		if in, _, _ := io.Input(); !bytes.Equal(in, want) {
			t.Fatalf("Input after OnInput wrote into its data = %x, want %x", in, want)
		}
	}
}

// TestSetOutputCopies (SAFE-R02): SetOutput copies its data: the caller may
// reuse its slice at once, and the target receives what it gave.
func TestSetOutputCopies(t *testing.T) {
	a := startAdapter(t, "127.0.0.1:0")
	s := newScanner(t, dial(t, a.addr))
	ctx := ctxT(t)
	io, err := s.Open(ctx, owner(5*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = io.Shutdown(ctx) }()
	want := []byte{3, 1, 4, 1, 5, 9, 2, 6}
	src := append([]byte(nil), want...)
	if err := io.SetOutput(src); err != nil {
		t.Fatal(err)
	}
	for i := range src {
		src[i] = 0xFF
	}
	eventually(t, 3*time.Second, "output at the target", func() bool { return bytes.Equal(a.out.Data(), want) })
	time.Sleep(20 * time.Millisecond) // a few more intervals
	if got := a.out.Data(); !bytes.Equal(got, want) {
		t.Fatalf("output at the target after the caller reused its slice = %x, want %x", got, want)
	}
}
