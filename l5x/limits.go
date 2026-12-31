// SPDX-License-Identifier: MIT

package l5x

// Limits bound what [Parse] accepts from an untrusted file. A file above one
// of them fails with [ErrLimit].
type Limits struct {
	// FileSize is the size of the file in octets. It is also what bounds the
	// attributes of one element, which the XML decoder reads as a whole: a
	// file made of them takes several times its size in memory.
	FileSize int64
	// Depth is the depth of nested XML elements.
	Depth int
	// Components is the number of programs, Add-On Instructions and modules
	// together.
	Components int
	// Types is the number of data types, Members that of their members.
	Types, Members int
	// Tags is the number of tags, excluded ones included.
	Tags int
	// Values is the number of single values, elements, members and
	// structures in the values of all tags.
	Values int
	// Text is the number of octets kept of values and descriptions.
	Text int
	// NameLength is the length of a name or another attribute that is kept,
	// in octets.
	NameLength int
	// Nesting is how deep data types may contain each other.
	Nesting int
	// AliasDepth is how many aliases may follow each other.
	AliasDepth int
}

// DefaultLimits returns the limits [Parse] uses unless told otherwise.
func DefaultLimits() Limits {
	return Limits{
		FileSize:   128 << 20,
		Depth:      64,
		Components: 1 << 14,
		Types:      1 << 14,
		Members:    1 << 18,
		Tags:       1 << 18,
		Values:     1 << 20,
		Text:       64 << 20,
		NameLength: 512,
		Nesting:    32,
		AliasDepth: 16,
	}
}

// maxAttributes bounds the attributes of one element, and maxSkipped the
// different names of elements that are counted; the others are counted as
// "(other)".
const (
	maxAttributes = 256
	maxSkipped    = 256
)

// Option configures [Parse].
type Option func(*Limits)

// WithLimits replaces the limits. A field that is not positive keeps its
// default.
func WithLimits(l Limits) Option {
	return func(d *Limits) {
		if l.FileSize > 0 {
			d.FileSize = l.FileSize
		}
		for _, f := range []struct{ to, from *int }{
			{&d.Depth, &l.Depth}, {&d.Components, &l.Components},
			{&d.Types, &l.Types}, {&d.Members, &l.Members},
			{&d.Tags, &l.Tags}, {&d.Values, &l.Values}, {&d.Text, &l.Text},
			{&d.NameLength, &l.NameLength}, {&d.Nesting, &l.Nesting},
			{&d.AliasDepth, &l.AliasDepth},
		} {
			if *f.from > 0 {
				*f.to = *f.from
			}
		}
	}
}
