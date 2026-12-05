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
	"errors"
	"fmt"
	"reflect"
	"runtime/debug"

	"github.com/otfabric/go-ethernetip/internal/appframe"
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
	appframe.Call(f)
	return true
}

// Failed logs the application's code named name that did not return
// normally; v is what it ended with, rendered by Value.
func Failed(log *logx.Logger, name string, v any) {
	log.Error("application code did not return normally", "callback", name, "value", Value(v), "stack", string(debug.Stack()))
}

// The error types whose text is computed when they are made, by the
// standard library: their Error method runs no code of the application's.
var textErrors = map[reflect.Type]bool{
	reflect.TypeOf(errors.New("")):                                     true, // *errors.errorString; fmt.Errorf without %w
	reflect.TypeOf(fmt.Errorf("%w", errors.New(""))):                   true, // *fmt.wrapError
	reflect.TypeOf(fmt.Errorf("%w%w", errors.New(""), errors.New(""))): true, // *fmt.wrapErrors
}

// Value renders v, the value a panic of the application's code raised, by
// its type, without running any code of the application's: a String or
// Error method of the application's could block or panic again, on a
// goroutine of the library. A string, a boolean or a number of a
// predeclared type is rendered as is; an error of the runtime (an index
// out of range, a nil map write, a failed type assertion), of errors.New
// or of fmt.Errorf by its text, which the standard library computed
// (errors.Join is not trusted: its text calls the errors it joins); any
// other value by its type alone.
func Value(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case bool, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, uintptr,
		float32, float64, complex64, complex128:
		return fmt.Sprint(x)
	case error:
		t := reflect.TypeOf(v)
		pt := t
		if pt.Kind() == reflect.Pointer {
			pt = pt.Elem()
		}
		if textErrors[t] || pt.PkgPath() == "runtime" {
			return x.Error()
		}
	}
	return fmt.Sprintf("%T", v)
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
