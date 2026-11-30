// SPDX-License-Identifier: MIT

//go:build !race

package testenv

// Race is whether the tests run with the race detector, which allocates
// on its own: allocation budgets that count allocations exactly have a
// value for each.
const Race = false
