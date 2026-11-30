// SPDX-License-Identifier: MIT

// Package callback is how the library calls the application's code: a
// handler, a callback or a metrics hook that does not return normally is
// stopped at the library's boundary, logged at Error level with its stack,
// and reported to the library's caller, which then goes on as documented
// for that call. The process keeps running.
//
// A panic is recovered. A call of runtime.Goexit cannot be stopped: it ends
// the goroutine the code was called on, after its deferred functions ran.
// The library's goroutines that call the application's code therefore
// defer their cleanup, and those that serve more than one peer or
// connection continue their work on a new goroutine ([Resume]).
package callback

import (
	"fmt"
	"runtime/debug"

	"github.com/otfabric/go-ethernetip/internal/logx"
)

// goexit is what Do logs as the value of application code that called
// runtime.Goexit: since Go 1.21 a recover that returns nil during the
// unwinding of a deferred call means Goexit (panic(nil) panics with a
// *runtime.PanicNilError).
const goexit = "runtime.Goexit"

// Do calls f, the application's code named name ("OnData",
// "Object.ServeCIP", ...), and reports whether it returned normally. When it
// did not, the failure is logged to log with what it ended with (the panic
// value, or runtime.Goexit) and its stack, and Do returns false. After a
// runtime.Goexit, Do does not return: the goroutine ends.
func Do(log *logx.Logger, name string, f func()) (ok bool) {
	defer func() {
		if !ok {
			v := recover()
			if v == nil {
				v = goexit
			}
			Failed(log, name, v)
		}
	}()
	f()
	return true
}

// Failed logs the application's code named name that did not return
// normally; v is what it ended with.
func Failed(log *logx.Logger, name string, v any) {
	log.Error("application code did not return normally", "callback", name, "value", fmt.Sprint(v), "stack", string(debug.Stack()))
}

// Resume is deferred first by a library goroutine that calls the
// application's code: when the goroutine ends before it set *done, the
// application's code ended it with runtime.Goexit, and Resume calls
// restart, which continues the goroutine's work on a new one. restart runs
// while the old goroutine unwinds, after the deferred functions registered
// after Resume.
func Resume(done *bool, restart func()) {
	if !*done {
		restart()
	}
}
