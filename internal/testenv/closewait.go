// SPDX-License-Identifier: MIT

package testenv

import (
	"context"
	"errors"
	"time"
)

// LaterCloseWaits checks the Close contract for concurrent callers
// (lifecycle.md, item 1 with item 4): while the first Close is held inside
// application code that it waits for, a later Close does not return; once
// the application code is released, both return.
//
// first and later each run one Close. started reports whether the first
// has begun (the component is marked closed); release lets the
// application code that holds the first Close return. Each wait is
// bounded by LeakWait.
func LaterCloseWaits(t reporterF, first, later func(), started func() bool, release func()) {
	t.Helper()
	firstDone := make(chan struct{})
	go func() {
		first()
		close(firstDone)
	}()
	for deadline := time.Now().Add(LeakWait); !started(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			release()
			t.Fatalf("the first Close has not started")
			return
		}
	}
	laterDone := make(chan struct{})
	go func() {
		later()
		close(laterDone)
	}()
	select {
	case <-laterDone:
		release()
		t.Fatalf("a later Close returned while the first was still running")
		return
	case <-firstDone:
		release()
		t.Fatalf("the first Close returned while application code held it")
		return
	case <-time.After(100 * time.Millisecond):
	}
	release()
	for name, ch := range map[string]chan struct{}{"first": firstDone, "later": laterDone} {
		select {
		case <-ch:
		case <-time.After(LeakWait):
			t.Fatalf("the %s Close has not returned after the application code did", name)
			return
		}
	}
}

// LaterCloseBounded checks the bound of a later Close (lifecycle.md, item
// 4): while the first Close is held inside application code, a later one
// whose context ends first returns an error that matches want (the
// package's ErrClosed) and the context's error; once the application code
// is released, the first returns.
func LaterCloseBounded(t reporterF, first func(), later func(context.Context) error, started func() bool, release func(), want error) {
	t.Helper()
	defer release()
	firstDone := make(chan struct{})
	go func() {
		first()
		close(firstDone)
	}()
	for deadline := time.Now().Add(LeakWait); !started(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the first Close has not started")
			return
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := later(ctx); !errors.Is(err, want) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a later Close past its context = %v, want %v and the context's deadline", err, want)
		return
	}
	select {
	case <-firstDone:
		t.Fatalf("the first Close returned while application code held it")
		return
	default:
	}
	release()
	select {
	case <-firstDone:
	case <-time.After(LeakWait):
		t.Fatalf("the first Close has not returned after the application code did")
	}
}
