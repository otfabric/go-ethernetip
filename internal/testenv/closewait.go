// SPDX-License-Identifier: MIT

package testenv

import "time"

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
