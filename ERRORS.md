# Error semantics

Functions return errors that match the sentinels of the root package with
`errors.Is`, wrapped with detail, or typed errors that carry the peer's
answer, matched with `errors.As`. A bare `errors.New` never leaves a public
function.

## Sentinels

| Sentinel | Meaning | Typical cause |
|---|---|---|
| `ErrClosed` | the client, connection, scanner or server was closed by the application | a call after `Close` |
| `ErrNotConnected` | no registered session | a request after the session was lost, without `WithAutoReconnect` |
| `ErrConnectFailed` | the session could not be established | dial refused, TLS handshake, RegisterSession refused (with an `*EncapError`) |
| `ErrConnectionLost` | the TCP connection ended during a request | peer closed, reset, write failed |
| `ErrTimeout` | no answer within the request's deadline (the earlier of the context's and `WithTimeout`); an I/O connection's consumed data stopped; the `JoinGroup` of an `implicit.MulticastConn` did not return within the endpoint's close timeout (`Open`), or its `Close` within the bound (`Endpoint.Close`) | silent peer; I/O timeout; an application `Conn` that hangs |
| `ErrProtocol` | the peer violated the protocol | reply to another service, malformed reply, a Forward_Open reply for another triad, packet above `WithMaxPacket`; Logix: a type code that is neither one octet nor a structure, a fragment of another type, more data than the elements read, a fragmented read beyond 16 MiB or 65536 fragments, template attributes not requested or twice, a template definition above 1 MiB |
| `ErrSession` | encapsulation-level refusal | every `*EncapError` matches it |
| `ErrBusy` | a limit was reached | reserved for limits reported locally; 16 joins of an `implicit.MulticastConn` that have not returned (`Open`) |
| `ErrUnsupported` | the peer does not support the service or attribute, or the platform lacks a feature | `*CIPError` with status 0x08 or 0x14; `*EncapError` invalid command; multicast on an unsupported OS, or on an `implicit.Endpoint` whose `Conn` is not a `MulticastConn` |
| `ErrInvalidOption` | an option or argument cannot be used | bad option values, paths that do not encode, values that do not fit (a `Reset` type above 255, more than 65535 attributes for `GetAttributeList`, an RPI below 1 µs) |
| `ErrRefused` | an application-defined decision refused the operation | a client's allow-lists: an encapsulation command `client.WithAllowedCommands`, a CIP service `client.WithAllowedServices` or a connection path `client.WithAllowedConnections` does not allow, or a request they cannot check (a carrier or a Forward_Open that does not decode); nothing is sent and the error is a `*client.RefusedError`; a refused RegisterSession also matches `ErrConnectFailed`. The reason in a server's security events |
| `ErrCallbackExited` | application code ended the library goroutine it was called on with `runtime.Goexit` | the reason of a server security event, and of the closing of a connection whose Forward_Open's configuration `OnWrite` ended its goroutine |

A cancelled context returns `context.Canceled` (not `ErrTimeout`); a
deadline returns an error matching both `ErrTimeout` and
`context.DeadlineExceeded`.

## Sentinels of the subpackages

These packages stand alone (a decoder, a file parser), so their input errors
are their own. The client and server turn a bad frame into `ErrProtocol` or a
CIP status; the sentinels below reach code that calls the packages directly.

| Sentinel | Meaning | Typical cause |
|---|---|---|
| `cip.ErrTruncated` | data ends before the structure it encodes | a decoder given a short buffer |
| `cip.ErrMalformed` | data that does not encode a valid structure | an unknown segment type, an inconsistent length, an out-of-range value |
| `cip.ErrTooLarge` | a value too large for the field that carries its size | a path above 255 words, a string longer than its length prefix allows, a Multiple Service Packet above 65535 services, a connection size that needs Large_Forward_Open |
| `eds.ErrSyntax` | text that is not an EDS file; every `*eds.SyntaxError` matches it and adds the position | `eds.Parse` on a file with a broken section or entry |
| `logix.ErrTagName` | a tag name that does not parse | `logix.ParseTag` |
| `logix.ErrType` | a value used with a type it does not have | `Value` accessors on another type, a template's data that does not fit the structure |
| `server.ErrDecisionEnded` | an `Authorizer` allowed an operation after the server closed or the connection ended; it matches `ErrRefused` | a decision that blocked past `Close` or `Disconnect` |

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
| TCP connections beyond 2 × `WithMaxSessions` + 16, registered or not | closed on accept, without answer |
| delayed UDP ListIdentity replies beyond 256 waiting | not answered |
