# Error semantics

Functions return errors that match the sentinels of the root package with
`errors.Is`, wrapped with detail, or typed errors that carry the peer's
answer, matched with `errors.As`. A bare `errors.New` never leaves a public
function.

## Sentinels

| Sentinel | Meaning | Typical cause | Retryable |
|---|---|---|---|
| `ErrClosed` | the client, connection, scanner or server was closed by the application | a call after `Close` | no |
| `ErrNotConnected` | no registered session | a request after the session was lost, without `WithAutoReconnect` | after `Connect` (or with `WithAutoReconnect`) |
| `ErrConnectFailed` | the session could not be established | dial refused, TLS handshake, RegisterSession refused (with an `*EncapError`) | yes, with a backoff; not a TLS verification failure |
| `ErrConnectionLost` | the TCP connection ended during a request | peer closed, reset, write failed | a read, after reconnecting; a write or other state change had an unknown outcome: check before repeating it |
| `ErrTimeout` | no answer within the request's deadline (the earlier of the context's and `WithTimeout`); an I/O connection's consumed data stopped; the `JoinGroup` of an `implicit.MulticastConn` did not return within the endpoint's close timeout (`Open`), or its `Close` within the bound (`Endpoint.Close`) | silent peer; I/O timeout; an application `Conn` that hangs | as `ErrConnectionLost`: a state-changing request may have been carried out |
| `ErrProtocol` | the peer violated the protocol | reply to another service, malformed reply, a Forward_Open reply for another triad, packet above `WithMaxPacket`; Logix: a type code that is neither one octet nor a structure, a fragment of another type, more data than the elements read, a fragmented read beyond 16 MiB or 65536 fragments, template attributes not requested or twice, a template definition above 1 MiB | no |
| `ErrSession` | encapsulation-level refusal | every `*EncapError` matches it | invalid session handle (0x64): after reconnecting; otherwise no |
| `ErrBusy` | a limit was reached | reserved for limits reported locally; 16 joins of an `implicit.MulticastConn` that have not returned (`Open`) | yes, later |
| `ErrUnsupported` | the peer does not support the service or attribute, or the platform lacks a feature | `*CIPError` with status 0x08 or 0x14; `*EncapError` invalid command; multicast on an unsupported OS, or on an `implicit.Endpoint` whose `Conn` is not a `MulticastConn` | no |
| `ErrInvalidOption` | an option or argument cannot be used | bad option values, paths that do not encode, values that do not fit (a `Reset` type above 255, more than 65535 attributes for `GetAttributeList`, an RPI below 1 µs) | no |
| `ErrRefused` | an application-defined decision refused the operation | a client's allow-lists: an encapsulation command `client.WithAllowedCommands`, a CIP service `client.WithAllowedServices` or a connection path `client.WithAllowedConnections` does not allow, or a request they cannot check (a carrier or a Forward_Open that does not decode); nothing is sent and the error is a `*client.RefusedError`; a refused RegisterSession also matches `ErrConnectFailed`. The reason in a server's security events | no (the application's decision) |
| `ErrCallbackExited` | application code ended the library goroutine it was called on with `runtime.Goexit` | the reason of a server security event, and of the closing of a connection whose Forward_Open's configuration `OnWrite` ended its goroutine | no |

A cancelled context returns `context.Canceled` (not `ErrTimeout`); a
deadline returns an error matching both `ErrTimeout` and
`context.DeadlineExceeded`. One exception: a client's connection attempt
whose transport (the dialer, the TLS handshake, RegisterSession) does not
return within 100 ms of the end of its context is abandoned, and its error
matches `ErrTimeout` and wraps the context's error, `context.Canceled`
included.

## Sentinels of the subpackages

These packages stand alone (a decoder, a file parser), so their input errors
are their own. The client and server turn a bad frame into `ErrProtocol` or a
CIP status; the sentinels below reach code that calls the packages directly.

| Sentinel | Meaning | Typical cause | Retryable |
|---|---|---|---|
| `cip.ErrTruncated` | data ends before the structure it encodes | a decoder given a short buffer | no |
| `cip.ErrMalformed` | data that does not encode a valid structure | an unknown segment type, an inconsistent length, an out-of-range value | no |
| `cip.ErrTooLarge` | a value too large for the field that carries its size | a path above 255 words, a string longer than its length prefix allows, a Multiple Service Packet above 65535 services, a connection size that needs Large_Forward_Open | no |
| `encap.ErrTruncated` | data ends before the encapsulation structure it encodes | a header, an item count or an item cut short; an item longer than the data left | no |
| `encap.ErrMalformed` | data that does not encode a valid encapsulation structure | a header length that disagrees with the data, more than `encap.MaxItems` items, octets after the last item, an address item of the wrong size | no |
| `encap.ErrTooLarge` | a packet longer than the limit given to `encap.ReadPacket`, or data that does not fit a length field | a peer's packet above `WithMaxPacket` | no |
| `implicit.ErrMalformed` | a datagram that is not an I/O message | not two items, not a sequenced address and connected data, a payload shorter than its format needs | no |
| `eds.ErrSyntax` | text that is not an EDS file; every `*eds.SyntaxError` matches it and adds the position | `eds.Parse` on a file with a broken section or entry | no |
| `eds.ErrInvalid` | an EDS file that parses, but an entry a typed view reads is missing or has an impossible value; or an argument of which no file, path text or code can be made | `File.Device`, `Params`, `Assemblies`, `Connections`, `ParseEPATH`, `Build`, `GenerateGo` | no |
| `l5x.ErrSyntax` | data that is not an L5X file; every error of `l5x.Parse` but one of the reader is an `*l5x.Error` with the line | a file that is not XML, has another root, a document type declaration or an attribute twice | no |
| `l5x.ErrUnsupported` | an L5X file with a schema revision other than 1.0 | `l5x.Parse` | no |
| `l5x.ErrInvalid` | an L5X file that contradicts itself | a name twice in one scope, a type that contains itself, a circle of aliases, a BIT without its host | no |
| `l5x.ErrLimit` | a file, or a name given to `Lookup`, above a limit of `l5x.Limits` | `l5x.Parse`, `Project.Lookup` | with `l5x.WithLimits`, for a file that is trusted |
| `l5x.ErrNotFound` | the project has no tag, member, element or bit of that name | `Project.Lookup` | no |
| `l5x.ErrUnresolved` | a name that the file does not describe: a tag of a module, of another program by a leading backslash, of a safety part, or a member of a type that is not in the file | `Project.Lookup` | no |
| `logixproject.ErrNoSelection` | a selection without a tag | `FingerprintSelection`, `WriteSelection` | no |
| `logixsnapshot.ErrFormat` | a file that is not a snapshot or not in the one form of its version, or a snapshot that a program put together and that contradicts itself: values that do not fit their types, times that are not in order | `logixsnapshot.Parse`, `Snapshot.Write`, `Compare` | no |
| `logixsnapshot.ErrVersion` | a snapshot of another version of the format | `logixsnapshot.Parse` | no |
| `logixsnapshot.ErrLimit` | more tags, types, members, values or octets than a snapshot may have; there is no part of one | `Take`, `Parse`, `Snapshot.Write`, `Compare` | with fewer tags |
| `logix.ErrTagName` | a tag name that does not parse | `logix.ParseTag` | no |
| `logix.ErrType` | a value used with a type it does not have | `Value` accessors on another type, a template's data that does not fit the structure | no |
| `logix.ErrMismatch` | a Go type is not the type the controller gives the tag, or the controller answered another type than its template says; every `*logix.MismatchError` matches it and lists the differences by member | `Bind`, `Binding.Read`, `Binding.Write` | no: change the Go type |
| `logix.ErrAccess` | the tag or structure may not be accessed that way: a predefined, Add-On-Defined or module structure as a whole, a system tag, a write to a tag that the controller lists as read-only, or whose external access it does not tell | `Bind`, `Binding.Write`, `Binding.WriteMembers` | no: bind `ByMember`; `WithoutAccessCheck` when the access is not told; or not at all |
| `logix.ErrChanged` | the controller's tags or structures changed, or the session was opened again, since the binding was made; nothing was written, unless the error matches `logix.ErrOutcomeUnknown` too: then the change was seen only after a write was sent | `Binding` methods; `logixproject.CompareController`, when they changed during the comparison; `logixsnapshot.Take`, when they, the identity or the connection changed during the collection; `logix.TagServer.SetAllAt` and `logixsim.Player`, whose scenario has ended | after `Bind` again; compare again |
| `logix.ErrNoChangeMark` | the controller does not tell whether its tags changed: a download is in progress, or it has no object of class 0xAC | `ReadChangeMark`, `CheckChanges`, `Bind`, `Binding` methods; `logixproject.CompareController` when the mark is gone at its end | later; `WithoutChangeCheck` for a device without the object |
| `logix.ErrOutcomeUnknown` | a write was sent and nothing says whether it took effect: no answer, a connection that ended, a later fragment that failed, or a change of the controller around the write | `Write`, `WriteTags`, `Binding.Write`, `Binding.WriteMembers` | **never by itself**: read the tag and decide |
| `server.ErrDecisionEnded` | an `Authorizer` allowed an operation after the server closed or the connection ended; it matches `ErrRefused` | a decision that blocked past `Close` or `Disconnect` | no |

## Typed errors

**`*ethernetip.CIPError`** — a CIP response whose general status is not
success: `Service`, `Path` (of the request), `Status` (`cip.GeneralStatus`),
`Extended` (the additional status words as sent) and `Data` (data that came
with the error). For general status 0x01 the first extended word is a
`cip.ConnectionStatus` of the Connection Manager, named in the message:

```text
ethernetip: Forward_Open @6/1: connection failure (0x01), extended 0x0127 (invalid O->T size) 0x0026
```

Methods that return a response return it **together with** the error, so
that the data of partial transfers (0x06), Get_Attribute_List errors (0x0A)
and embedded service errors (0x1E) is not lost. `client.ResponseError(req,
resp)` turns an embedded response of a Multiple Service Packet into an
error. `ethernetip.StatusOf(err)` returns the general status.

**`*ethernetip.EncapError`** — an encapsulation status other than success:
`Command` and `Status` (`encap.Status`: invalid command 0x01, insufficient
memory 0x02, incorrect data 0x03, invalid session handle 0x64, invalid
length 0x65, unsupported protocol 0x69).

**`*server.RefusalError`** — what an `Authorizer` returns to choose the
answer of a refusal: `Status` and `Extended` (a CIP refusal, 0x0F by
default), `Encap` (the encapsulation status of a refused RegisterSession or
TCP discovery) and `Err`, the reason, which it unwraps to. Its text is not
sent.

**`*client.RefusedError`** — something the client refused to send because
one of its allow-lists does not allow it; nothing of it was sent. `List`
(the allow-list), `Command` (the encapsulation command refused, or the one
that would have carried the request), `Service` (the CIP service refused,
or the Forward_Open of a refused connection), `Path` (for a refused
connection, its path as it would have been sent, a copy) and `Err` (why a
request could not be checked: a Multiple Service Packet, an
Unconnected_Send, an embedded request or a Forward_Open that does not
decode). It matches `ErrRefused`. Not retryable.

**`*eds.SyntaxError`** — an `eds.ErrSyntax` with its position: `Line` and
`Msg`. It matches `eds.ErrSyntax`. Not retryable.

**`*l5x.Error`** — an error of `l5x.Parse` with its place: `Line`, `Where`
(the declaration), `Msg` and `Err`, one of the sentinels above, which it
matches. Not retryable.

A `*ethernetip.CIPError` is retryable later only for a resource the target
is short of: general status 0x02 (resource unavailable), or 0x01 with
extended status 0x0113 (out of connections); any other status repeats. A size refusal of a Class 3 Forward_Open (0x01 with 0x0109, 0x0127 or 0x0128,
the largest size the target accepts in the second extended word) and a
Large_Forward_Open refused with 0x08 are retried by `OpenConnection` itself
when `ConnectionOptions.NegotiateSize` is set; the error returned is the
last refusal. An
`*ethernetip.EncapError` follows `ErrSession` above.

## Errors the server answers

| Situation | Answer |
|---|---|
| unknown class (a class ID above 0xFFFF too), instance | 0x05 path destination unknown |
| unknown attribute | 0x14 attribute not supported |
| service not supported | 0x08 |
| set of a read-only attribute | 0x0E |
| set data too short / too long | 0x13 / 0x15 |
| output assembly owned by an I/O connection | 0x0C object state conflict |
| a request handler that does not return normally (`ServeCIP`, a `SymbolHandler`, a `ServiceFunc`, an `Attribute` function, the reset handler, `Assembly.OnWrite` for Set_Attribute_Single, `logix.TagServer.OnWrite`); within a Multiple Service Packet, that service only | 0x10 device state conflict, logged at Error level with its stack |
| a Forward_Open whose configuration data's `Assembly.OnWrite` does not return normally | 0x10 device state conflict; no connection is opened |
| a tag request to `logix.TagServer` that waited in `CheckRead` or `CheckWrite` while `Replace` changed the database | 0x10 device state conflict; nothing is read or written |
| a tag request to `logix.TagServer` for a member, a whole structure or a constant whose access does not allow it | 0x0F privilege violation |
| a request, Forward_Open or Forward_Close the `Authorizer` refused (a panic or a late allow too) | 0x0F privilege violation, with the triad for a Forward_Open or Forward_Close, or what a `*server.RefusalError` selects |
| a RegisterSession / TCP discovery the `Authorizer` refused | status 0x0002 / 0x0001, or what a `*server.RefusalError` selects |
| a TCP connection or UDP discovery the `Authorizer` refused | closed / not answered |
| application code that calls `runtime.Goexit` on the server's goroutine (a handler, a decision, a metrics hook, an event observer) | the packet in hand is not answered; the connection goes on |
| malformed path | 0x04 path segment error; a path that runs past the message 0x26 |
| Forward_Open refusals | 0x01 with the extended status of [CATALOG.md](CATALOG.md) (0x0100 duplicate triad, 0x0106 ownership conflict, 0x0109/0x0127/0x0128 sizes, 0x0112 RPI, 0x0113 out of connections (`WithMaxConnections`, `WithMaxConnectionsPerOriginator`), Class 3 O->T below 4 or T->O below 6 octets 0x0127/0x0128 with the smallest size, 0x0114-0x0116 electronic key, 0x0117/0x012A/0x012B paths, 0x0119 listen-only without producer, 0x0311 port, 0x0315 segment, ...) |
| Forward_Close of an unknown connection | 0x01 / 0x0107 |
| Unconnected_Send to a route that is not this slot | 0x01 / 0x0311 with the remaining path size |
| Logix: unknown tag; index beyond the end; wrong type (a type code above one octet too) | 0x05; 0xFF / 0x2105; 0xFF / 0x2107 |
| encapsulation: no session, wrong handle | status 0x64 |
| encapsulation: malformed common packet format | status 0x03 |
| encapsulation: unknown command | status 0x01 |
| encapsulation: packet above `WithMaxPacket` | status 0x65, then the connection is closed |
| encapsulation: options not zero | discarded without answer |
| a reply larger than an encapsulation packet (SendRRData), a SendUnitData, or the T->O size of its Class 3 connection (sequence count included) can carry | 0x11 reply data too large |
| TCP connections beyond 2 × `WithMaxSessions` + 16, registered or not, or beyond one source's share of them (an eighth, and at least one more than its share of sessions, `WithMaxSessionsPerSource`) | closed on accept, without answer |
| RegisterSession beyond `WithMaxSessions` or one source's share (`WithMaxSessionsPerSource`, an eighth by default) | status 0x02 |
| delayed UDP ListIdentity replies beyond 256 waiting | not answered |
