// SPDX-License-Identifier: MIT

// Package logixproject relates a Logix project that was read from an L5X file
// (package l5x) to another project and to a controller (package logix).
//
//   - [Compare] compares two projects, and [CompareController] a project with
//     what a controller says about its tags and types. The result tells what
//     agrees, what certainly differs, and what cannot be told: a declaration
//     that cannot be verified is [Indeterminate] and never [Compatible].
//   - [Fingerprint] identifies the declarations of a project, or of the tags
//     that a program uses ([FingerprintSelection]).
//
// Neither is an identity of a running project. A controller does not tell
// which project it runs, and two projects that declare the same can do
// different things. No result here authorises a write; that is for the checks
// of [logix.Bind].
//
// The projects are those of [l5x.Parse]. Nothing here writes to a controller.
package logixproject
