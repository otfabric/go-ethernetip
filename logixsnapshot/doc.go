// SPDX-License-Identifier: MIT

// Package logixsnapshot saves the values of chosen tags of a Logix controller
// and compares what was saved.
//
//   - [Take] reads the tags with their types. It sends no write.
//   - [Snapshot.Write] and [Parse] write and read the file format, version 1
//     (docs/SNAPSHOT.md). The same state gives the same text but for the times,
//     every value of a type in it comes back with the same bits, and what is
//     written can be read. The form is no protection against manipulation.
//   - [Compare] tells what differs: types and values, each by itself.
//
// A snapshot is not of one instant: the program of the controller runs while
// the tags are read, and each tag has its own time. It is no backup of a
// project, and there is no way back into the controller. That two snapshots
// have the same identity or the same project fingerprint does not show that a
// controller runs that project.
package logixsnapshot
