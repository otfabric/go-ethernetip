// SPDX-License-Identifier: MIT

// Package logx is how the library writes its log entries: a constant message
// plus key-value fields. They go to the application's logger as structured
// fields when it implements ethernetip.FieldLogger, and as one formatted line
// otherwise.
//
// The application's logger is application code: an entry for which it
// panics, or for which a logged value panics while it is formatted
// (Error, String, LogValue), is dropped and counted ([Logger.Failures]);
// the library goes on. A runtime.Goexit in it cannot be stopped and ends
// the goroutine, as in any callback.
package logx

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"

	ethernetip "github.com/otfabric/go-ethernetip"
)

// Logger writes entries of one component. A nil *Logger discards everything,
// so call sites need no nil checks.
type Logger struct {
	base   ethernetip.Logger
	fields ethernetip.FieldLogger   // base with the component fields, when structured
	ctx    ethernetip.ContextLogger // base, when context-aware
	static []any                    // component fields, for the context path
	prefix string                   // for the formatted path
	debug  func() bool
	// failures counts the entries the application's logger did not
	// write because it panicked; shared by the loggers With derives.
	failures *atomic.Uint64
	// lane, when set, writes the entries (OnLane); debugOn is then what
	// the application's DebugEnabled last said, asked on the lane.
	lane    *Lane
	debugOn *atomic.Bool
}

// OnLane returns a logger whose entries lane writes, on its goroutine:
// the caller of an entry runs no code of the application's. DebugEnabled
// then reports what the application's logger said for the previous entry
// the lane wrote (true until then). A nil l returns nil.
func (l *Logger) OnLane(lane *Lane) *Logger {
	if l == nil {
		return nil
	}
	c := *l
	c.lane = lane
	c.debugOn = new(atomic.Bool)
	c.debugOn.Store(true)
	return &c
}

// queued reports whether the entry e went to the lane: then the caller
// does not write it.
func (l *Logger) queued(e func()) bool {
	if l.lane == nil {
		return false
	}
	direct := *l
	direct.lane = nil
	l.lane.push(func() {
		e()
		if direct.debug != nil {
			l.debugOn.Store(direct.DebugEnabled())
		}
	})
	return true
}

// New returns a logger for a component ("client", "server"). kv are fields
// every entry of the component carries. A nil base returns nil.
func New(base ethernetip.Logger, component string, kv ...any) *Logger {
	if base == nil {
		return nil
	}
	l := &Logger{base: base, prefix: "ethernetip " + component, failures: new(atomic.Uint64)}
	l.static = append([]any{"component", "ethernetip." + component}, kv...)
	if fl, ok := base.(ethernetip.FieldLogger); ok {
		l.fields = fl.With(l.static...)
	}
	l.ctx, _ = base.(ethernetip.ContextLogger)
	if d, ok := base.(interface{ DebugEnabled() bool }); ok {
		l.debug = d.DebugEnabled
	}
	if len(kv) > 0 {
		l.prefix += format(kv)
	}
	return l
}

// With returns a logger that adds kv to every entry.
func (l *Logger) With(kv ...any) *Logger {
	if l == nil {
		return nil
	}
	c := *l
	c.static = append(append([]any(nil), l.static...), kv...)
	if l.fields != nil {
		c.fields = l.fields.With(kv...)
	}
	c.prefix += format(kv)
	return &c
}

// Failures returns the number of entries dropped because the application's
// logger panicked while writing them.
func (l *Logger) Failures() uint64 {
	if l == nil {
		return 0
	}
	return l.failures.Load()
}

// recoverEntry is deferred by each entry: a panic of the application's
// logger drops the entry and is counted.
func (l *Logger) recoverEntry() {
	if recover() != nil {
		l.failures.Add(1)
	}
}

// DebugEnabled reports whether a debug entry would be written. It is true
// unless the application's logger says otherwise.
func (l *Logger) DebugEnabled() bool {
	if l == nil {
		return false
	}
	if l.debug == nil {
		return true
	}
	if l.lane != nil {
		return l.debugOn.Load()
	}
	defer l.recoverEntry()
	return l.debug()
}

// format renders fields as " key=value ...".
func format(kv []any) string {
	var sb strings.Builder
	for i := 0; i+1 < len(kv); i += 2 {
		fmt.Fprintf(&sb, " %v=%v", kv[i], kv[i+1])
	}
	return sb.String()
}

func (l *Logger) line(msg string, kv []any) string {
	return l.prefix + ": " + msg + format(kv)
}

// Debug writes a debug entry.
func (l *Logger) Debug(msg string, kv ...any) {
	if l == nil || l.queued(func() { l.unqueued().Debug(msg, kv...) }) {
		return
	}
	defer l.recoverEntry()
	switch {
	case l.fields != nil:
		l.fields.DebugKV(msg, kv...)
	default:
		l.base.Debugf("%s", l.line(msg, kv))
	}
}

// Info writes an informational entry.
func (l *Logger) Info(msg string, kv ...any) {
	if l == nil || l.queued(func() { l.unqueued().Info(msg, kv...) }) {
		return
	}
	defer l.recoverEntry()
	switch {
	case l.fields != nil:
		l.fields.InfoKV(msg, kv...)
	default:
		l.base.Infof("%s", l.line(msg, kv))
	}
}

// Warn writes a warning.
func (l *Logger) Warn(msg string, kv ...any) {
	if l == nil || l.queued(func() { l.unqueued().Warn(msg, kv...) }) {
		return
	}
	defer l.recoverEntry()
	switch {
	case l.fields != nil:
		l.fields.WarnKV(msg, kv...)
	default:
		l.base.Warnf("%s", l.line(msg, kv))
	}
}

// Error writes an error entry.
func (l *Logger) Error(msg string, kv ...any) {
	if l == nil || l.queued(func() { l.unqueued().Error(msg, kv...) }) {
		return
	}
	defer l.recoverEntry()
	switch {
	case l.fields != nil:
		l.fields.ErrorKV(msg, kv...)
	default:
		l.base.Errorf("%s", l.line(msg, kv))
	}
}

// DebugContext writes a debug entry that belongs to the request ctx came
// with, through the application's ContextLogger when it has one.
func (l *Logger) DebugContext(ctx context.Context, msg string, kv ...any) {
	if l == nil || l.queued(func() { l.unqueued().DebugContext(ctx, msg, kv...) }) {
		return
	}
	if l.ctx != nil {
		defer l.recoverEntry()
		l.ctx.DebugContext(ctx, msg, append(append([]any(nil), l.static...), kv...)...)
		return
	}
	l.Debug(msg, kv...)
}

// WarnContext is the warning counterpart of DebugContext.
func (l *Logger) WarnContext(ctx context.Context, msg string, kv ...any) {
	if l == nil || l.queued(func() { l.unqueued().WarnContext(ctx, msg, kv...) }) {
		return
	}
	if l.ctx != nil {
		defer l.recoverEntry()
		l.ctx.WarnContext(ctx, msg, append(append([]any(nil), l.static...), kv...)...)
		return
	}
	l.Warn(msg, kv...)
}

// unqueued returns l writing its entries on the calling goroutine.
func (l *Logger) unqueued() *Logger {
	c := *l
	c.lane = nil
	return &c
}
