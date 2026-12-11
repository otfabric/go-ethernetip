// SPDX-License-Identifier: MIT

// Package closewait makes a Close safe to call more than once and from
// multiple goroutines: the first call does the work and closes a channel
// when it is done, and the later calls wait for that channel.
package closewait

import "context"

// Wait waits until done is closed, the first Close having returned, or
// until ctx ends, and then returns ctx's error. Called from application
// code that the library runs (inside), it returns nil at once: the first
// Close may be waiting for the very goroutine it runs on.
func Wait(ctx context.Context, done <-chan struct{}, inside bool) error {
	if inside {
		return nil
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
