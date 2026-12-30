// SPDX-License-Identifier: MIT

package logix

import "context"

// ReadBinding is a [Binding] that cannot write, whatever the controller
// allows: for a tag that must not be written by a program for a reason the
// controller does not know, such as a constant or an alias of a project. It
// is safe for concurrent use, and ends as a Binding does.
type ReadBinding[T any] struct {
	b *Binding[T]
}

// BindReadOnly is [Bind], with the same checks and options, for a tag that is
// only read.
func BindReadOnly[T any](ctx context.Context, c *Client, tag string, opts ...BindOption) (*ReadBinding[T], error) {
	b, err := Bind[T](ctx, c, tag, opts...)
	if err != nil {
		return nil, err
	}
	return &ReadBinding[T]{b: b}, nil
}

// Tag returns the name the binding was made with.
func (r *ReadBinding[T]) Tag() string { return r.b.Tag() }

// Read reads the value as [Binding.Read] does.
func (r *ReadBinding[T]) Read(ctx context.Context) (T, error) { return r.b.Read(ctx) }
