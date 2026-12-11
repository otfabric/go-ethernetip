// SPDX-License-Identifier: MIT

// Package server is an EtherNet/IP target (adapter) of explicit and
// implicit messages.
//
// [New] returns a [Server] with the standard objects (Identity, Message
// Router, Assembly, Connection Manager, Port, TCP/IP Interface and Ethernet
// Link). The application adds its own objects ([Server.RegisterObject],
// [NewObject], [StandardObject]), assemblies for Class 0 and Class 1 I/O
// ([Server.AddAssembly]) and Logix symbols ([Server.HandleSymbols]), then
// serves TCP 44818 and UDP 2222 ([Server.ListenAndServe], or [Server.Listen]
// and [Server.Serve]). [Server.Shutdown] and [Server.Close] end it within
// their bound ([WithCloseTimeout]).
//
// Every input from the network is bounded ([WithMaxPacket],
// [WithMaxSessions], [WithMaxConnections], ...). An application decides
// which peers may do what with an [Authorizer] ([WithAuthorizer]), which
// fails closed, and observes refusals, limits and malformed input as typed
// [SecurityEvent] values ([WithSecurityEvents]). Errors match the sentinels
// of the root package with errors.Is; a refusal the application decided is
// a [*RefusalError].
package server
