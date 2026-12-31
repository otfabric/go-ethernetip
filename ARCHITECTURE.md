# Architecture

## Layers and packages

```
            application
  ┌──────────┬──────────┬──────────┬─────────┐
  │  client  │ scanner  │  server  │  logix  │   roles
  └────┬─────┴────┬─────┴────┬─────┴────┬────┘
       │          │          │          │
  ┌────┴──────────┴──────────┴──────────┴────┐
  │    cip  (messages, EPATH, Connection     │   CIP
  │          Manager services, catalog)      │
  ├──────────────────────┬───────────────────┤
  │ encap (TCP 44818:    │ implicit (UDP     │   EtherNet/IP
  │ header, CPF, items)  │ 2222: I/O)        │
  └──────────────────────┴───────────────────┘
  eds: Electronic Data Sheets, independent of the network
  l5x: Logix projects from L5X files, independent of all of the above
  logixproject: above l5x and logix, a project beside a controller
  logixsim: above l5x, logix and server, a project as a simulated controller
  logixsnapshot: above l5x, logix and logixproject, values of tags in a file
```

| Package | Responsibility | Depends on |
|---|---|---|
| `cip` | CIP data types, EPATH segments (padded and packed), requests and responses, Multiple Service Packet, Forward_Open/Large/Close, Unconnected_Send, Identity, the generated catalog (classes, services, statuses, data types, device types, vendors) | — |
| `encap` | Encapsulation header and commands, `ReadPacket` over a stream, common packet format and its items (identity, services, sockaddr, sequenced and connected address) | `cip` |
| `implicit` | I/O datagram codec, real-time formats, an `Endpoint` (one UDP socket, dispatch by connection ID, multicast membership) and the `Connection` runtime (production at the RPI, consumption with sequence checks and watchdog) | `cip`, `encap`, root |
| `client` | Explicit originator: session, request correlation, routing, Class 3 connections, Forward_Open/Close, discovery | `cip`, `encap`, root |
| `scanner` | I/O originator: Forward_Open of Class 0/1 connections over a `client.Client`, an `implicit.Connection` per connection, reconnect | `client`, `implicit` |
| `server` | Target: sessions, Message Router, standard objects, Connection Manager, Class 0/1/3 target connections | `cip`, `encap`, `implicit` |
| `logix` | Logix tag services (client over a `client.Doer`), templates, UDT decoding; `TagServer` emulation plugged into `server` | `client`, `server`, `cip` |
| `eds` | EDS parser, typed views, validation, formatter, builder, Go generator | `cip` |
| `l5x` | Reader of Logix projects in L5X files: declarations, values as exported, aliases and access ([ADR 0002](docs/adr/0002-l5x-project-model.md)) | — |
| `logixproject` | Comparison of a Logix project with another one or with a controller, fingerprint of its declarations, Go code for its tags | `l5x`, `logix`, `cip`, root |
| `logixsim` | A Logix project as a simulated controller: rules for a simulated layout, start values, scenarios on a clock, faults | `l5x`, `logix`, `server`, `cip`, root |
| `logixsnapshot` | The values of chosen tags with their types in a file, and what differs between two of them; reads only ([ADR 0003](docs/adr/0003-logix-snapshots.md)) | `logixproject`, `l5x`, `logix`, `client`, `cip`, root |
| root `ethernetip` | Sentinel and typed errors, `Logger` family, `Metrics` family, `State` | `cip`, `encap` |

Vendor extensions stay in `logix` and `l5x`, which do not import each
other; what needs a project and a controller is above both, in
`logixproject`, `logixsim` and `logixsnapshot`. No package imports these but
`logixsnapshot`, which uses the comparison of `logixproject` (`TestLayers`). `cip`, `client` and `server` know
nothing of Logix beyond a `server.SymbolHandler` hook for symbolic paths
and the catalog entries marked *vendor*.

## Goroutines

**Client.** One goroutine per session reads packets and dispatches them:
replies to unconnected requests by sender context (a 64-bit counter), Class
3 replies by connection ID and sequence count. Callers block in `Do` on a
buffered channel; `WithMaxPending` bounds the requests in flight with a
semaphore. Writes are serialised by a mutex. When the read loop ends, every
pending request fails with the session's error and its Class 3 connections
end.

**Server.** `Serve` accepts connections; each TCP connection has one
goroutine that reads, handles and answers its packets in order, so requests
of one session are never reordered. The UDP explicit socket has one
goroutine. Object handlers run on the session goroutine; objects must be
safe for concurrent use across sessions. Class 3 connections have an
inactivity timer (`time.AfterFunc`).

**I/O.** An `implicit.Endpoint` has one goroutine per socket that receives
datagrams and hands each to the consuming connection. Each
`implicit.Connection` has one goroutine that produces at its RPI, on
`Trigger` (change of state) and runs the watchdog, which the receive path
resets through a channel: the timer is owned by that goroutine alone.
Neither runs application code but a connection's `OnTimeout`, after which
its goroutine ends: production sends the data of `SetProduced`, a
connection's `OnData` is called from its mailbox on a delivery goroutine
of its own, and socket errors, `IOMetrics` and drops are reported off
them. The server's and the scanner's own code (`internal/iohook`) copies
the data on these goroutines and signals their delivery goroutines.

**Scanner.** One `implicit.Connection` per I/O connection; a reconnect
goroutine only while reopening after a timeout.

Every goroutine is tied to a `Close`: `Client.Close`, `Server.Close`,
`Scanner.Close`, `IO.Close`, `Endpoint.Close`. The e2e suite checks after
all its tests that no goroutine or file descriptor is left. Every
goroutine that runs application code is a worker of its component's group
(`internal/workers`) and runs that code inside `Worker.App`, through the
library's one call into application code, `internal/appframe.Call`.
`Close` and `Shutdown` wait for the workers within their bound (the close
timeout, also for `Shutdown(context.Background())`), then count those
still inside application code as abandoned (`Abandoned`, cumulative;
`AbandonedRunning`, those not returned yet). A `Close` called from
application code finds `appframe.Call`'s frame on its stack
(`appframe.Inside`; no goroutine identity): it does not wait for the one
worker left inside application code, which may be its own, and counts
it. A call it does not recognise waits for its caller until the bound. The application's data callbacks of the cyclic path, an output
assembly's `OnWrite` for I/O data, a scanner connection's `OnInput` and
an I/O connection's `OnData`, run on a delivery goroutine of the
assembly or connection (`internal/latest`): the receiving goroutine
stores the data and signals, the delivery goroutine calls the
application with the latest data, and data that arrives meanwhile
replaces data not yet delivered and is counted. `Close` stops the
delivery, waits within its bound for a call in progress and counts it
past the bound; an idle delivery goroutine ends at once. The server
writes its log entries on a logging goroutine of its own (256 waiting at
most, the rest dropped and counted), and the I/O endpoint and the scanner
log the failures of their delivery calls the same way. Application code is
called through `internal/callback`, which stops a call that does not
return normally at the library's boundary and logs it.

## Protocol machines

**Session (client).** dial → RegisterSession (answered before the reader
starts) → connected → on error disconnected; `WithAutoReconnect` reconnects
on the next request. The session's reader runs no application code: the
packets it reads are reported to `OnPacketReceived` from a ring of 1024,
the packets it drops (log entries, `OnDecodeError`) and the end of a
session (log entry, state handler, `OnDisconnect`) on goroutines of the
client's that `Close` and `Shutdown` wait for within their bound and
count as abandoned past it.

**Forward_Open (server).** decode → triad unique → connection limit →
route prefix is this slot → path: electronic key (vendor, device type,
product code, revision with compatibility), network segments, class,
instance/points, data segment → RPI range → transport class: 3 (Message
Router path, point-to-point) or 0/1 (assembly points: config, O->T, T->O;
sizes with the real-time format overhead; owner rules: one exclusive owner
per output assembly, input-only heartbeats, listen-only only beside a
multicast producer) → IDs (O->T chosen by the target; T->O the
originator's, or the shared multicast production's) → reply with Sockaddr
Info items (O->T when the I/O port is not 2222, T->O for multicast). Each
refusal is general status 0x01 with the extended status of the catalog.

**I/O connection.** produce every RPI: encapsulation sequence +1 always,
Class 1 sequence count +1 when the data or run/idle changes; consume: drop
wrong source address, wrong size, old encapsulation sequence (serial
arithmetic); deliver when the sequence count is newer; reset the watchdog
on every accepted datagram; timeout after RPI × 4 << multiplier.

## Defensive decoding

Every decoder works on a byte slice through `cip.Reader`, whose first
short read sets a sticky error, or checks lengths before slicing. Counts in
messages (items, services, segments, attributes, tags) are compared with
the octets that carry them before anything is allocated, and are bounded
(`encap.MaxItems`, the 255-word path limit, 256 path segments, 1000 embedded
services, `WithMaxPacket` for whole packets). Fuzz targets cover the
decoders TESTING.md lists and the server's dispatch of Logix requests; the
corpus seeds are in `testdata/fuzz`.

`l5x` reads a stream of XML elements and builds its model as it goes.
Depth, attributes, names, text and every kind of record are counted against
`l5x.Limits`, a document type declaration is refused, and an array takes
memory for the elements the file has, not for the dimensions it states.
