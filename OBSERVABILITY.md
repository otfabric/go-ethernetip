# Observability

## Logging

Logging is silent by default. Clients, scanners, servers and I/O endpoints
take a `ethernetip.Logger` (`WithLogger`):

- `Logger` — `Debugf`, `Infof`, `Warnf`, `Errorf`; `NopLogger()`,
  `NewStdLogger(*log.Logger)`.
- `FieldLogger` — adds `With` and the `...KV` methods; when the logger
  implements it, every entry is a constant message with fields
  (`component`, `remote`, `session`, `connection`, `ot`, `to`, `error`, ...)
  instead of a formatted line.
- `ContextLogger` — context-aware entries, for trace identifiers.
- `NewSlogLogger(handler)` / `NewSlogFieldLogger(handler)` wrap a
  `log/slog` handler and implement all three.

Messages are constant strings ("session registered", "connection opened",
"Forward_Open refused", "I/O connection timed out", ...): filter on them.
Debug entries are only built when the handler is enabled for debug. An
entry for which the logger panics is dropped and the library goes on.

A server writes its entries on a logging goroutine of its own, one at a
time and after the call that made them returned, so that a slow logger
delays no session and never holds `Close` past its bound: at most 256
wait, and those beyond, or made after `Shutdown` closed the logging
goroutine, are dropped and counted (`Server.DroppedLogEntries`). Its
debug entries are built while the logger said, for the previous entry it
wrote, that debug is enabled. The I/O endpoint and the scanner write the
entry for a delivery call that panicked (`OnData`, `OnInput`, an
`IOMetrics` hook) on such a goroutine of their own as well, also at most
256 waiting. `Close` and `Shutdown` log nothing on their caller: what they
abandon is in their error and in `Abandoned` and `AbandonedRunning`.

Application code that does not return normally (a handler, a callback, a
metrics hook, the state handler) is logged at Error level with the message
"application code did not return normally" and the fields `callback` (the
call site: `OnData`, `OnTimeout`, `OnInput`, `OnState`,
`Object.ServeCIP`, `SymbolHandler.ServeSymbol`, `Assembly.OnWrite`,
`state handler`, `Metrics.OnConnect`, `ServerMetrics.OnHandled`,
`IOMetrics.OnIOSent`, `Authorizer`, `SecurityEvents`, ...), `value` (what it
ended with: `runtime.Goexit`, or the panic value rendered by its type
alone, without calling a `String` or `Error` method of the application's;
a string, a number, and an error of the runtime, of `errors.New` or of
`fmt.Errorf` keep their text) and `stack`. The library then goes on as the
callback's documentation states. A call of `runtime.Goexit` ends the
library goroutine it was made on: the library continues on a new one, and
the work in hand is lost.

The I/O endpoint's socket errors (a read that fails, such as an ICMP error
the system reports on the socket; a datagram not sent) are counted
(`implicit.EndpointStats.ReceiveErrors`, `SendErrors`) and logged at Debug
level off the cyclic goroutines, one entry per kind for those since the
previous entry ("I/O receive errors", "I/O datagrams not sent"), with a
`count` field and the latest error.

## Metrics

`WithMetrics(m)` takes an `ethernetip.Metrics`: `OnConnect`, `OnDisconnect`,
`OnPacketSent`, `OnPacketReceived` (encapsulation command and size) and
`OnDecodeError`. Embed `ethernetip.NopMetrics` to implement only what you
need. On a client, `OnPacketReceived` does not run on the session's
reader: the reader puts each packet in a ring of 1024, and a goroutine of
the client's calls the hook once per packet, in order; packets that find
the ring full are counted (`DropStats.ReportsDropped`). The packets
the reader drops (of another session, malformed SendUnitData, for an
unknown connection, replies without a pending request) are counted
(`client.Client.Drops`) and reported off the reader, one call at a time:
one log entry per reason with a `count` field, and one `OnDecodeError`
call for the malformed packets since the previous one, with the latest
error; drops covered by a report of others are counted in
`DropStats.ReportsCoalesced`. A value that also implements:

- `ethernetip.RequestMetrics` (client) gets `OnRequest` and
  `OnRequestDone` with the service, duration and error of every explicit
  request;
- `ethernetip.ServerMetrics` (server) gets `OnHandled` (service, general
  status, duration), `OnConnectionOpened` (when the connection is
  registered, before the Forward_Open reply is written) and
  `OnConnectionClosed` (with `ErrTimeout` for timeouts, nil for
  Forward_Close, `ErrConnectionLost` with the session or the multicast
  production, `ErrClosed` for `Close` and `CloseConnection`);
- `ethernetip.IOMetrics` (server, I/O endpoints) gets `OnIOSent`,
  `OnIOReceived` and `OnIODropped` with the reason, one of the constants
  `implicit.DropUnknownConnection`, `DropWrongSource`, `DropWrongSize`,
  `DropOldSequence` and `DropMalformed`. `OnIODropped` is called off the
  I/O endpoint's receiving goroutine, one call at a time: drops of a
  reason that occur while a call is in progress or waits are reported by
  one later call, with the address of the latest, and counted in
  `implicit.EndpointStats.DropReportsCoalesced`. An `IOMetrics` that also
  implements `ethernetip.IODropConnMetrics` gets `OnIODroppedConn` in place
  of `OnIODropped`, with the connection ID of the latest drop (the one the
  datagram carried, 0 for one that does not decode). A scanner's own
  endpoint gets its metrics from `scanner.WithMetrics`. `implicit.Endpoint.Stats`
  and `implicit.Connection.Stats` count every drop. `OnIOSent` and
  `OnIOReceived` are called off the cyclic goroutines too, one call per
  datagram, in order, by a goroutine of the endpoint's: at most 1024
  datagrams wait for their call, and those beyond are not reported and are
  counted in `implicit.EndpointStats.IOReportsDropped`.

`OnDisconnect`'s error is nil when the application closed the connection
and, on the server, when the peer closed it too.

Callbacks run on the protocol goroutines: they must be safe for concurrent
use and must not block. Count with `sync/atomic`, or hand values on with a
send in a `select` that has a `default` case and counts what it drops; a
plain send on a buffered channel blocks once the channel is full, and with
it the goroutine that called the hook (for `IOMetrics`, only the calls of
`IOMetrics` after it). A metrics hook that does not
return normally is logged as above; what the library sends and answers
does not change.

## Security events

`server.WithSecurityEvents(f)` reports `server.SecurityEvent` values, one
kind per fact, each at the stage its kind documents:

| Kind | Stage |
|---|---|
| `EventConnectionRefused` | an accepted TCP connection closed before it was served (`Limit` or the Authorizer's `Err`) |
| `EventHandshakeFailed` | a TLS handshake failed (`Peer` has `Conn` and `Remote`, no `TLS`) |
| `EventConnectionOpened` / `EventConnectionClosed` | the server starts serving a connection / its stream, session and Class 3 connections are closed (`Err` nil for the peer, `Close` or `Disconnect`) |
| `EventSessionRegistered` / `EventSessionRefused` | the session is in the table (the reply is written next) / refused with `EncapStatus` |
| `EventDecision` | the Authorizer decided (`Op`, the request's `Service`, `Class`, `Instance`; `Err` nil allows) |
| `EventMalformed` | input that breaks framing, structure or sequence (`EncapStatus` when answered) |
| `EventLimit` | a limit was reached (`Limit`) and what exceeded it refused |
| `EventForwardOpenRefused` | a Forward_Open refusal is decided (`Status`, `Extended`, the triad in `Connection`), before it is written |
| `EventCIPConnectionOpened` / `EventCIPConnectionClosed` | a CIP connection is registered (the reply is written next) / stopped (`Err` as `OnConnectionClosed`) |
| `EventCallbackExited` | application code ended a server goroutine with `runtime.Goexit` |

Security events that the server reports off the goroutine that detected
them wait in queues of their own, apart from the metrics and log reports:

| Queue | Events | Capacity | Losses counted in |
|---|---|---|---|
| UDP socket | `EventMalformed`, `EventLimit`, `EventCallbackExited` of UDP discovery | 64 | `Server.DroppedEvents()` |
| connection ends | `EventCIPConnectionClosed`; `EventConnectionClosed`, `EventConnectionRefused`, `EventHandshakeFailed` of a TCP connection that ended while the server serves | 64 | `Server.DroppedEvents()` |
| reports (not security events) | `ServerMetrics.OnConnectionClosed`, `Metrics.OnDisconnect` and the log entry of those connections | 64 | `Server.DroppedReports()` |

Each queue keeps its order and has a goroutine of its own: a metrics hook
or a logger that blocks, or a full report queue, delays and drops no
security event. A connection's security event and its metrics hook may
therefore run at the same time, on two goroutines. `Shutdown` reports what
each queue holds within its one bound and counts the rest in that queue's
counter.

The TCP connections closed at accept beyond the server's limit
(`LimitTCPConnections`) or one source's share (`LimitTCPConnectionsPerSource`)
are reported by one goroutine at a time: those closed while a report runs
are counted, and the next report carries their number
(`SecurityEvent.Count`) in one `EventLimit`, one `EventConnectionRefused`
and one Warn entry for each limit ("too many TCP connections: connections
closed", "too many TCP connections from one source: connections closed",
with `count`, `limit` and the latest `remote`). A RegisterSession beyond
`WithMaxSessions` or one source's share is reported as an `EventLimit` of
`LimitSessions` or `LimitSessionsPerSource`.

The UDP discovery requests the server does not answer because of a limit
(`LimitDiscoveryDecisions`, `LimitDiscoveryDecisionsPerSender`,
`LimitPendingDiscovery`) are also counted (`Server.DiscoveryRefusals`) and
logged at Warn level ("UDP discovery requests not answered: ...", with
`count` and the latest `sender`) by a goroutine of the server, one entry per
limit for the refusals since its previous entry: the UDP socket neither
waits for the logger nor chooses how often it runs.

Every event carries `Peer` (`Conn`, the server's number of the TCP
connection, `Remote`, `Session`, `TLS`) and, about a packet, `Packet`, its
number on the connection: `Peer.Conn` and `Packet` join an event to the
decision and the request handler (`Request.Peer`, `server.PeerOf`) of the
same packet. They are keys, not metric labels. f runs on the goroutine
that detected the event, or on a queue of the server's own (see
`WithSecurityEvents`), and must return at once; a panic is logged and
changes nothing. Unset, the events and the decision points cost
nothing: allocation tests pin the explicit request path and the I/O receive
path.

### Client

`client.WithSecurityEvents(f)` reports `client.SecurityEvent` values of
three kinds. `EventMalformed`: the target sent something that does not
decode, keyed by `Session` (and the `ConnID` of a Class 3 request): a
reply, reported on the caller before it gets `ErrProtocol` (`Count` 1), or
SendUnitData packets the session's reader dropped, reported off the reader
and coalesced as `OnDecodeError` is (`Count` packets, `Err` the latest's
error; the counts add up to `Client.Drops().Malformed`).
`EventHandshakeFailed`: the TLS handshake of a connection the
client dialed (`WithTLS`) failed, at `Connect`, `Dial` or a reconnection,
and the connection was closed with nothing else sent; `Err` is the
handshake's error (`*tls.CertificateVerificationError` when the client did
not verify the target's certificate, `tls.AlertError` when the target
refused the handshake, the context's error at a timeout), which the caller
also gets wrapped in `ErrConnectFailed`; `Session` and `ConnID` are 0.
`EventRefused`: an allow-list (`WithAllowedCommands`,
`WithAllowedServices`, `WithAllowedConnections`) refused something before
it was sent. `Err` is the `*client.RefusedError` the caller also gets (the
list, the command, the service, a Forward_Open's connection path); the
stage is the refusal decided, nothing sent, except for UnRegisterSession,
which `Close` leaves out and reports after the session ended. Each event
carries `Target` (the address dialed), `Session` (the target's session
handle, 0 before a session, as for a refused RegisterSession) and, for a
Class 3 request, `ConnID` (its O->T connection ID): keys, not metric
labels. f runs synchronously on the goroutine that tried to send (the
caller, or a scanner's reconnecting goroutine) and must return at once; a
panic is logged and changes nothing. Unset, the check of a request costs no
allocation (`TestPermittedAllocations`), and the I/O datagrams of an open
connection are never checked.

## State

`Client.State()` and `IO.State()` return `ethernetip.State`
(disconnected, connecting, connected, timed-out); `WithStateHandler` and
`IOConfig.OnState` report changes. `IO.Stats()` and
`implicit.Connection.Stats()` count datagrams sent, received, dropped and
duplicated; `implicit.Endpoint.Stats()` counts the datagrams dropped before
any connection saw them (malformed, unknown connection ID). The server
exposes `Sessions()`, `Connections()` (IDs, triad, RPIs, path),
`IOStats(otConnID)` (the counters of one I/O connection) and the Connection Manager's counters (instance 1, attributes 1
to 8: open requests, format, resource and other rejects, close requests and
rejects, connection timeouts), readable over the network.
