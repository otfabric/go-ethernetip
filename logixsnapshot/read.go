// SPDX-License-Identifier: MIT

package logixsnapshot

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/logix"
)

// readsAtOnce is how many values are read between two looks at the clock.
const readsAtOnce = 64

// request is one value to read by its name.
type request struct {
	owner *wantedTag
	name  string
	node  node
	dims  []int
	dest  *Value
}

// count is the number of elements in the request: BOOLs of an array are read
// 32 at a time.
func (r *request) count() int {
	n := max(elements(r.dims), 1)
	if len(r.dims) > 0 && r.node.atom == cip.TypeBOOL {
		return n / 32
	}
	return n
}

// values is how many values the request brings, up to a number above the limit.
func (r *request) values() int {
	if n := elements(r.dims); n > 0 {
		return 1 + times(r.node.values(), n)
	}
	return r.node.values()
}

// read reads the values of all tags that have a type.
func (c *collector) read(ctx context.Context, wanted []*wantedTag) error {
	var todo []request
	for _, w := range wanted {
		if w.tag.Type == "" {
			continue
		}
		var err error
		if todo, err = c.plan(todo, request{w, w.tag.Name, w.node, w.tag.Dims, &w.tag.Value}, w.whole); err != nil {
			return err
		}
	}
	started := map[*wantedTag]bool{}
	for len(todo) > 0 {
		chunk := todo[:min(readsAtOnce, len(todo))]
		todo = todo[len(chunk):]
		from := c.clock.now()
		results, err := c.ask(ctx, chunk)
		if err != nil {
			return err
		}
		to := c.clock.later()
		for i := range chunk {
			r := &chunk[i]
			if !started[r.owner] {
				started[r.owner], r.owner.tag.From = true, from
			}
			r.owner.tag.To = to
			switch u := refusal(results[i].Err); {
			case results[i].Err == nil:
				*r.dest = decode(r, results[i].Value)
			case u != nil && u.Status == uint8(cip.StatusPrivilegeViolation) && r.node.st != nil:
				// A member may not be read: then the others by name (1756-PM020H,
				// page 33).
				c.values -= r.values()
				if todo, err = c.plan(todo, *r, false); err != nil {
					return err
				}
			case u != nil:
				*r.dest = Value{Unreadable: u}
			case errors.Is(results[i].Err, ethernetip.ErrProtocol):
				*r.dest = Value{Unreadable: unreadable(CodeMismatch)}
			case errors.Is(results[i].Err, ethernetip.ErrInvalidOption):
				// Its path has more than the 255 words that a request can hold.
				*r.dest = Value{Unreadable: unreadable(CodeSize)}
			default:
				return fmt.Errorf("%s: %w", r.name, results[i].Err)
			}
		}
	}
	return nil
}

// ask sends the requests, together where the controller takes that.
func (c *collector) ask(ctx context.Context, rs []request) ([]logix.Result, error) {
	tags := make([]logix.TagRead, len(rs))
	for i := range rs {
		tags[i] = logix.TagRead{Tag: rs[i].name, Count: rs[i].count()}
	}
	out := make([]logix.Result, len(tags))
	if _, ok := c.d.(interface {
		MultipleService(context.Context, []cip.Request) ([]cip.Response, error)
	}); ok {
		var err error
		if out, err = c.lc.ReadTags(ctx, tags); refusal(err) == nil {
			return out, err
		}
		// The packet of several was refused as such.
	}
	for i, t := range tags {
		out[i].Value, out[i].Err = c.lc.Read(ctx, t.Tag, t.Count)
	}
	return out, nil
}

// plan adds the requests for r to todo: one when the value may be read as a
// whole, and else one for each member that is a single value or an array of
// them. The number of values is known before any is read.
func (c *collector) plan(todo []request, r request, whole bool) ([]request, error) {
	n := elements(r.dims)
	if r.node.st == nil || whole && r.node.st.whole {
		// What is not asked for is one value: the reason.
		not := ""
		switch {
		case n > MaxValues || r.count() > math.MaxUint16 || len(r.name) > maxName:
			not = CodeSize
		case n > 0 && r.node.atom == cip.TypeBOOL && n%32 != 0:
			not = CodeType
		}
		if not != "" {
			c.values++
			*r.dest = Value{Unreadable: unreadable(not)}
		} else {
			c.values += r.values()
			todo = append(todo, r)
		}
		if c.values > MaxValues {
			return nil, fmt.Errorf("%w: more than %d values", ErrLimit, MaxValues)
		}
		return todo, nil
	}
	parts := len(r.node.st.fields)
	if n > 0 {
		parts = n
	}
	if c.values++; c.values > MaxValues-parts {
		return nil, fmt.Errorf("%w: more than %d values", ErrLimit, MaxValues)
	}
	r.dest.Parts = make([]Value, parts)
	for i := range r.dest.Parts {
		part := request{owner: r.owner, dest: &r.dest.Parts[i], node: r.node}
		if n > 0 {
			part.name = r.name + indexOf(i, r.dims)
		} else {
			f := &r.node.st.fields[i]
			part.name, part.node = r.name+"."+f.name, f.node
			if f.n > 0 {
				part.dims = []int{f.n}
			}
		}
		var err error
		if todo, err = c.plan(todo, part, whole); err != nil {
			return nil, err
		}
	}
	return todo, nil
}

// indexOf writes the index of element i of an array, the last index counting
// fastest.
func indexOf(i int, dims []int) string {
	at := make([]string, len(dims))
	for k := len(dims) - 1; k >= 0; k-- {
		at[k] = strconv.Itoa(i % dims[k])
		i /= dims[k]
	}
	return "[" + strings.Join(at, ",") + "]"
}

// values is how many values one value of the type has, itself included, up to
// a number above the limit.
func (n *node) values() int {
	if n.st == nil {
		return 1
	}
	if n.st.values == 0 {
		sum := 1
		for i := range n.st.fields {
			f := &n.st.fields[i]
			one := f.node.values()
			if f.n > 0 {
				one = 1 + times(one, f.n)
			}
			sum = min(sum+one, MaxValues+1)
		}
		n.st.values = sum
	}
	return n.st.values
}

// decode takes the answer to a request apart.
func decode(r *request, v logix.Value) Value {
	want := logix.Value{Type: r.node.atom}
	switch {
	case r.node.st != nil:
		want.Handle = r.node.st.handle
	case r.node.atom == 0:
		want.Handle = logix.StringHandle
	case r.node.atom == cip.TypeBOOL && len(r.dims) > 0:
		want.Type = cip.TypeDWORD
	}
	n := elements(r.dims)
	f := field{node: r.node, n: n}
	if v.Type != want.Type || v.Handle != want.Handle || int64(len(v.Data)) != f.octets() {
		return Value{Unreadable: unreadable(CodeMismatch)}
	}
	return f.decode(v.Data)
}

// decode reads the octets of a field, whose number was checked.
func (f *field) decode(b []byte) Value {
	switch {
	case f.n == 0:
		return f.node.decode(b)
	case f.node.atom == cip.TypeBOOL:
		v := Value{Parts: make([]Value, f.n)}
		for i := range v.Parts {
			v.Parts[i].Text = strconv.FormatBool(b[i/8]>>(i%8)&1 != 0)
		}
		return v
	}
	v, size := Value{Parts: make([]Value, f.n)}, f.node.size()
	for i := range v.Parts {
		v.Parts[i] = f.node.decode(b[i*size : (i+1)*size])
	}
	return v
}

func (n *node) decode(b []byte) Value {
	switch {
	case n.st != nil:
		v := Value{Parts: make([]Value, len(n.st.fields))}
		for i := range n.st.fields {
			f := &n.st.fields[i]
			if f.bit >= 0 {
				v.Parts[i].Text = strconv.FormatBool(b[f.off]>>f.bit&1 != 0)
				continue
			}
			v.Parts[i] = f.decode(b[f.off : f.off+int(f.octets())])
		}
		return v
	case n.atom == 0:
		return Value{Text: stringText(b)}
	}
	s, err := atomText(n.atom, b)
	if err != nil {
		return Value{Unreadable: unreadable(CodeMismatch)}
	}
	return Value{Text: s}
}

// types returns the structures that the tags are made of.
func (c *collector) types(wanted []*wantedTag) ([]Type, error) {
	seen := map[string]bool{}
	var out []Type
	var add func(st *structure)
	add = func(st *structure) {
		if st == nil || seen[fold(st.name)] {
			return
		}
		seen[fold(st.name)] = true
		t := Type{Name: st.name}
		for i := range st.fields {
			f := &st.fields[i]
			t.Members = append(t.Members, Member{Name: f.name, Type: f.node.name, Elements: f.n})
			add(f.node.st)
		}
		out = append(out, t)
	}
	for _, w := range wanted {
		add(w.node.st)
	}
	if len(out) > MaxTypes {
		return nil, fmt.Errorf("%w: %d types", ErrLimit, len(out))
	}
	slices.SortFunc(out, func(a, b Type) int { return strings.Compare(fold(a.Name), fold(b.Name)) })
	return out, nil
}
