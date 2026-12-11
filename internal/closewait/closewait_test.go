// SPDX-License-Identifier: MIT

package closewait

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestWait(t *testing.T) {
	done := make(chan struct{})
	if err := Wait(context.Background(), done, true); err != nil {
		t.Fatalf("inside application code: %v, want nil at once", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if err := Wait(ctx, done, false); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("first Close still running: %v, want the context's error", err)
	}
	time.AfterFunc(5*time.Millisecond, func() { close(done) })
	if err := Wait(context.Background(), done, false); err != nil {
		t.Fatalf("after the first Close: %v", err)
	}
}
