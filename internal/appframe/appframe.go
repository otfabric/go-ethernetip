// SPDX-License-Identifier: MIT

// Package appframe tells whether the calling goroutine runs application
// code that the library called: a Close or Shutdown called from a handler,
// a callback, a hook or a logger must not wait for the goroutine it runs
// on.
//
// The library calls the application's code through [Call], whose frame
// [Inside] looks for on the caller's stack (its entry address). No
// goroutine identity is involved. The answer says that the caller is
// application code of some component of the library's, not of which one:
// a Close that trusts it skips the wait for one goroutine of its own that
// runs application code, and counts that goroutine as abandoned, whether it
// was the caller or a goroutine of the component that another component's
// callback closes. Inside can report a false negative (a stack it cannot
// read); it never reports true for a goroutine that Call did not call. A
// false negative makes Close wait for its caller until its bound, then
// count it as abandoned.
package appframe

import (
	"reflect"
	"runtime"
)

// Call calls f, the application's code. It is the one frame through which
// the library runs application code, and Inside finds it on the stack: it
// is never inlined (TestCallNotInlined).
//
//go:noinline
func Call(f func()) {
	f()
}

// entry is the entry address of Call.
var entry = reflect.ValueOf(Call).Pointer()

// Inside reports whether the calling goroutine runs application code that
// Call called, at any depth. It walks the whole stack; it is meant for
// Close and Shutdown, not for a hot path.
func Inside() bool {
	pcs := make([]uintptr, 64)
	for {
		n := runtime.Callers(1, pcs)
		if n < len(pcs) {
			pcs = pcs[:n]
			break
		}
		pcs = make([]uintptr, 2*len(pcs))
	}
	frames := runtime.CallersFrames(pcs)
	for {
		f, more := frames.Next()
		if f.Entry == entry {
			return true
		}
		if !more {
			return false
		}
	}
}
