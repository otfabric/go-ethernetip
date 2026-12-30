// SPDX-License-Identifier: MIT

// Package held lets a caller inside the module ask a client for what it
// holds already, and for nothing that it would have to request.
package held

import (
	"context"
	"errors"
)

// ErrNotHeld is the error for what the client does not hold.
var ErrNotHeld = errors.New("not held, and not to be requested")

type key struct{}

// Only returns a context with which logix.Client.Template sends no request:
// it returns a template that the client holds, or [ErrNotHeld].
func Only(ctx context.Context) context.Context { return context.WithValue(ctx, key{}, true) }

// IsOnly reports whether ctx is one of [Only].
func IsOnly(ctx context.Context) bool { return ctx.Value(key{}) != nil }
