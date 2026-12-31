// SPDX-License-Identifier: MIT

package logixsim

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// wide is a project with a type of n members and a tag that gives them all.
func wide(t testing.TB, n int) func() {
	var ms, vs strings.Builder
	for i := range n {
		fmt.Fprintf(&ms, `<Member Name="M%d" DataType="DINT" %s/>`, i, rw)
		fmt.Fprintf(&vs, `<DataValueMember Name="M%d" DataType="DINT" Value="1"/>`, i)
	}
	p := project(t, `<DataTypes><DataType Name="T" Family="NoFamily" Class="User"><Members>`+ms.String()+`</Members></DataType></DataTypes><Tags>`+
		tag("X", "T", rw+` Constant="false"`, decorated(`<Structure DataType="T">`+vs.String()+`</Structure>`))+`</Tags>`)
	return func() { _ = simulate(t, p) }
}

// many is a project with n tags, and an alias and a type for each fourth.
func many(t testing.TB, n int) func() {
	var ts, tags strings.Builder
	for i := range n {
		tags.WriteString(tag(fmt.Sprintf("T%d", i), "DINT", rw+` Constant="false"`, decorated(`<DataValue DataType="DINT" Value="1"/>`)))
		if i%4 == 0 {
			tags.WriteString(alias(fmt.Sprintf("A%d", i), fmt.Sprintf("T%d", i)))
		}
		if i%16 == 0 {
			ts.WriteString(`<DataType Name="D` + fmt.Sprint(i) + `" Family="NoFamily" Class="User"><Members><Member Name="A" DataType="DINT" ExternalAccess="Read Only"/></Members></DataType>`)
		}
	}
	p := project(t, `<DataTypes>`+ts.String()+`</DataTypes><Tags>`+tags.String()+`</Tags>`)
	return func() { _ = simulate(t, p) }
}

// The work grows with the size of the file, and not with its square: a type
// can have as many members as a template counts.
func TestWorkGrowsWithTheFile(t *testing.T) {
	for name, build := range map[string]func(testing.TB, int) func(){"members": wide, "tags": many} {
		best := func(n int) time.Duration {
			f, d := build(t, n), time.Hour
			for range 3 {
				// Often enough for a clock that moves in steps of
				// milliseconds, as that of Windows can.
				began, took, runs := time.Now(), time.Duration(0), 0
				for took < 50*time.Millisecond {
					f()
					runs++
					took = time.Since(began)
				}
				d = min(d, took/time.Duration(runs))
			}
			return d
		}
		small, large := best(2000), best(16000)
		t.Log(name, small, large)
		if large > 32*small { // 8 times is linear, 64 times is the square
			t.Errorf("%s: %v for 2000, %v for 16000", name, small, large)
		}
	}
}
