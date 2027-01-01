// SPDX-License-Identifier: MIT

package logixproject

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/client"
	"github.com/otfabric/go-ethernetip/internal/testenv"
	"github.com/otfabric/go-ethernetip/logix"
)

type lockedDoer struct{ client.Doer }

func (d lockedDoer) Do(ctx context.Context, req cip.Request) (cip.Response, error) {
	if len(req.Path) > 0 && req.Path[0] == cip.ClassSegment(0xAC) {
		r := cip.Response{Status: cip.StatusDeviceStateConflict}
		return r, client.ResponseError(req, r)
	}
	return d.Doer.Do(ctx, req)
}

// A locked controller gives no values to compare: that nothing changed
// during the comparison is not known.
func TestCompareLockedController(t *testing.T) {
	p := project(t, `<Tags>`+tagOf("Speed", "DINT", "")+`</Tags>`)
	ts, c := serve(t, nil, nil)
	must(t, ts.AddTag("Speed", cip.TypeDINT))
	d := lockedDoer{c}
	r, err := CompareController(context.Background(), testenv.Must(logix.New(d, logix.WithExternalAccess())), p)
	must(t, err)
	whole := r.Declarations[0]
	if whole.Outcome != Indeterminate || !slices.ContainsFunc(whole.Reasons, func(x Reason) bool { return x.Code == CodeChange }) {
		t.Errorf("locked: %v, %+v", whole.Outcome, whole.Reasons)
	}
}

// logix.Bind takes no array of two dimensions, nor what is in one: the
// generator makes no binding that always fails.
func TestNoBindingInAMultidimensionalArray(t *testing.T) {
	p := project(t, `<DataTypes>`+typeOf("Pair", memberOf("A", "DINT", ""))+`</DataTypes><Tags>`+
		tagOf("Grid", "DINT", `Dimensions="2 2"`)+tagOf("Pairs", "Pair", `Dimensions="2 2"`)+tagOf("Line", "DINT", `Dimensions="4"`)+`</Tags>`)
	src := string(generate(t, p, "Grid[1,0]", "Pairs[0,1].A", "Line[2]"))
	if n := strings.Count(src, "logix.Bind["); n != 1 {
		t.Errorf("%d bindings, want that of Line[2]:\n%s", n, src)
	}
	if n := strings.Count(src, "in an array of 2 dimensions"); n != 2 {
		t.Errorf("%d reasons, want 2:\n%s", n, src)
	}
}

// Names that give one identifier are numbered in linear time.
func TestManyCollidingNames(t *testing.T) {
	g := &generator{idents: map[string]bool{"A_": true, "A__5": true}}
	const n = 200_000
	seen := make(map[string]bool, n)
	for range n {
		seen[g.ident("", "A:")] = true
	}
	if len(seen) != n || seen["A_"] || seen["A__5"] || !seen["A__2"] || !seen[fmt.Sprintf("A__%d", n+2)] {
		t.Errorf("%d different identifiers of %d", len(seen), n)
	}
}
