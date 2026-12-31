// SPDX-License-Identifier: MIT

// Package logixsim makes a simulated Logix controller from a project that was
// read from an L5X file (package l5x), for tests of clients without a
// controller.
//
//   - [New] builds the tags, data types, aliases, access and start values of
//     the project into an emulation (package logix) and reports what it left
//     out, and why ([Report]).
//   - [Layouts] places the members of the data types. An L5X file has no
//     offsets, so they are calculated by [Rules], each with its evidence. A type
//     with a member that no rule covers has no layout, and its tags are left out.
//   - [Controller.Play] sets values at given times ([Scenario]), on a clock that
//     the caller moves or in real time.
//   - [Controller.Inject] makes requests of clients fail ([Fault]): refused, late,
//     an answer or a connection lost. [Controller.Load] replaces the project.
//
// It is a simulation. No logic of the project runs, the layout of a structure
// is not claimed to be that of a real controller, and a client has to read it from the
// templates as it does there. That a program works here does not show that it
// works with a controller.
package logixsim
