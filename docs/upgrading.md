# Upgrading

What to check in an application when it moves to a release with changes
under "### Breaking" in RELEASE.md. Releases that are not listed need no
change.

## v0.15.0

### `implicit`: `SetProduced` replaces the Produce field of `Config`; `OnData` reports what it missed

Before v0.15.0 an `implicit.Connection` called the Produce function of its `Config` at every
production, and `Config.OnData` for every datagram with new data, both on
the goroutines every connection of the endpoint, or every listener of a
production, shares. From v0.15.0 no application code runs there.

- Give the data to send with `Connection.SetProduced(data, run)` whenever
  it changes, and at least once per `ProduceRPI` if the consumer must see
  it as fresh; each production sends the latest. `Stats.Repeated` counts
  the productions without new data since the previous one; signal stale
  data with `run` false (idle).
- `OnData` takes a third parameter, `missed`: the datagrams whose data a
  newer one replaced before delivery since the previous call
  (`Stats.Overwritten` counts them all). It runs on a goroutine of the
  connection's; an `OnData` that keeps state shared with other goroutines
  guards it.
- `Connection.Close` and `Endpoint.Close` no longer wait for an `OnData`
  call in progress; nothing is delivered after it.
- Applications of `server` and `scanner` need no change: `Assembly.OnWrite`
  and `IOConfig.OnInput` already worked this way.

### `client.Close` is bounded; `Shutdown(ctx)`

Before v0.15.0 `Client.Close` waited without a bound for the session's
reader, which ran `Metrics.OnPacketReceived`, and, when the session was
lost, the log entry, the state handler and `Metrics.OnDisconnect`. From
v0.15.0 the reader runs no application code, and `Close` is
`Shutdown` bounded by `WithCloseTimeout` (5 s by default).

- `OnPacketReceived` is called on a goroutine of the client's, once per
  packet, in order, after the packet was handled: a test that checks it
  right after a request waits for it, or closes the client first (`Close`
  waits for the reports within its bound). Packets beyond 1024 waiting are
  counted (`DropStats.ReportsDropped`), not reported.
- The state handler and `OnDisconnect` for a lost session, and
  `StateDisconnected` at `Close`, run on goroutines of the client's that
  `Close` waits for. Past the bound they are counted (`Abandoned`), and
  nothing more is reported.
- An application that wants another bound calls `Shutdown(ctx)`; it
  returns an error that matches `ethernetip.ErrClosed` and the context's
  error when it abandoned application code.

## v0.14.0

### `Close` is bounded; `Shutdown(ctx)`

Before v0.14.0 `Server.Close`, `implicit.Endpoint.Close`,
`implicit.Connection.Close`, `scanner.Scanner.Close` and `scanner.IO.Close`
waited for the application code in progress (a request handler, the
Authorizer, `Produce`, `OnData`, a reopen attempt in the client's
`Dialer`) until it returned. From v0.14.0 they wait for it until
`WithCloseTimeout` (5 s by default; the scanner's `Close` also within its
context), then stop waiting for the goroutines inside application code.

- An application whose handlers or callbacks may take longer than 5 s to
  return after `Close` sets `WithCloseTimeout` (server, I/O endpoint,
  scanner), or calls `Shutdown(ctx)` with the bound it wants.
- Past the bound, what an abandoned call returns is not used: a handler's
  reply is not sent, the Authorizer's decision refuses, a `Produce`'s data
  is not sent, and a connection that a scanner's reopen attempt opens is
  closed again. The goroutine runs until the call returns; `Abandoned`
  counts it, and `Close` logs it at Warn level.
- `Close` still returns nil (`Endpoint.Close`: the error of closing its
  socket). `Shutdown` returns an error that matches `ethernetip.ErrClosed`
  and the context's error when it abandoned application code.
- Application code that only reads state and returns promptly, as the
  callbacks' documentation asks, needs no change.

### The client's state handler hears of `StateConnecting` after the attempt

Before v0.14.0 `Client.Connect` reported `StateConnecting` to the
`WithStateHandler` function before it dialed, holding a lock of the client
for the whole attempt, and the handler had to not call the client. From
v0.14.0 the handler is called once the attempt ended, on the goroutine
that made it: `StateConnecting`, then `StateConnected` or
`StateDisconnected`, one state change at a time and in the order they
happened, with no lock held.

- A handler that starts a timer or shows progress at `StateConnecting`
  now sees it just before the outcome. An application that needs to know
  that an attempt is in progress reads `Client.State`, which says
  `StateConnecting` during the dial, as before.
- The handler may call the client: `Connect` returns at once when
  connected, and a request sent from it at `StateConnected` is answered.
- Concurrent calls of `Connect`, and requests reconnecting with
  `WithAutoReconnect`, wait for the attempt in progress within their own
  context and return its result, instead of dialing again after it.
- When `Close` runs during an attempt, the attempt reports
  `StateConnecting` and then `StateDisconnected` when it ends.

### The client reports dropped packets off its reader, coalesced

Before v0.14.0 the client's session reader called `Metrics.OnDecodeError`
for every malformed SendUnitData, and logged every packet it dropped. From
v0.14.0 it counts them (`Client.Drops`), and a goroutine of the client
reports them: one log entry per reason with a `count`, and one
`OnDecodeError` call for the malformed packets since the previous call,
with the latest error.

- An application that counts `OnDecodeError` calls to count malformed
  packets reads `Client.Drops().Malformed` instead.
- `OnDecodeError` for a dropped packet runs on another goroutine than the
  request that is answered after it: a test that checks it right after the
  request waits for it.
- `OnDecodeError` for a malformed reply to a request is still called on
  the request's goroutine, as before.

### A UDP sender holds at most 4 discovery decisions

With `server.WithAuthorizer`, v0.13.0 decided UDP discovery requests on
goroutines of their own, at most 32 in progress. From v0.14.0 one sender
(an IPv4 address, or the /64 of an IPv6 address) holds at most 4 of them:
its further requests are not answered while 4 of its decisions run, and
are reported as an `EventLimit` of `server.LimitDiscoveryDecisionsPerSender`.
An Authorizer that returns promptly sees no difference. Refusals at every
UDP discovery limit are counted (`Server.DiscoveryRefusals`) and logged at
Warn level, coalesced, off the UDP socket.

## v0.13.0

### `logix.TagServer.CheckRead` runs without the database's lock

Before v0.13.0 the function given to `CheckRead` was called with the tag
database locked for reading, and it was documented that it must be quick
and must not call the TagServer's methods. From v0.13.0 it is called
without the lock, as `CheckWrite` is.

- A check may now call `Get`, `Set` and the other methods of its
  TagServer; before, such a call could deadlock.
- Writes from other sessions and the application's `Set` run while a
  check runs. A check that needs a consistent view of several tags reads
  them itself (`Get`), and the read it allows is served with the tag's
  data as it is after the check, not as it was when the check started.
- A check that takes time holds only the session of the request it is
  asked for: the originator's request waits for it within its own
  timeout, and other sessions are served meanwhile.
- A success returned after the server closed or the request's connection
  ended serves nothing: the request is answered with general status 0x10
  (device state conflict).

A check that only reads state of its own that does not change while the
server runs (for example a map of access rights built before `Serve`)
needs no change.

### I/O `Assembly.OnWrite` and `IOConfig.OnInput` run on a delivery goroutine

Before v0.13.0 these callbacks ran on the I/O endpoint's receiving
goroutine, once per datagram with new data, and a slow one delayed every
connection of the endpoint until they timed out. From v0.13.0 the data is
stored when the datagram arrives (`Assembly.Data` and `Run`, `IO.Input`)
and the callback runs on a goroutine of its assembly or connection with
the latest data.

- A callback no longer sees every value: data that arrives while earlier
  data waits for delivery replaces it. `Assembly.Superseded` and
  `IO.Superseded` count what was not delivered. An application that needs
  every value reads it from the I/O stream it controls, not from the
  callback; the protocol itself delivers the latest value.
- The callback runs concurrently with the receiving goroutine: it gets
  its own copy of the data, valid during the call, as before.
- `Server.Close`, `Scanner.Close` and `IO.Close` do not wait for a call
  in progress any more, from any goroutine. Nothing is delivered after
  it. An application that must know its callback finished waits for that
  itself.
- `OnWrite` for Set_Attribute_Single and for a Forward_Open's
  configuration data is unchanged: synchronous, on the request's session.
- `implicit.Config.OnData`, for direct users of `implicit`, still runs on
  the receiving goroutine and must only copy the data into state it owns.

### Reports of the TCP connection limit carry a count

Before v0.13.0 each TCP connection refused at `LimitTCPConnections` was
reported on its own, as one `EventLimit` and one `EventConnectionRefused`.
From v0.13.0 at most one report is in flight; the connections refused
while it runs are reported together by the next one, whose
`SecurityEvent.Count` gives their number and whose `Peer.Remote` is the
address of the latest. An application that counts refused connections
adds `Count` instead of counting events. The connection is closed before
it is reported, and `Server.Close` does not wait for a report in
progress.

### The server's UDP callbacks run off the UDP goroutine

Before v0.13.0 the Authorizer's decision on a UDP discovery request
(`OpDiscovery`) and the security events of the UDP socket were called on
the server's one UDP goroutine. From v0.13.0:

- Each UDP discovery decision runs on a goroutine of its own, at most 32
  at a time; several may run at once, as decisions for TCP connections
  already do. A request that finds 32 in progress is not answered and is
  reported as an `EventLimit` of `LimitDiscoveryDecisions`.
- The security events of the UDP socket (malformed datagrams, the
  discovery limits) are reported on a goroutine of their own, in order,
  at most 64 waiting; `Server.DroppedEvents` counts those dropped beyond.
  The `EventDecision` of a UDP discovery request is reported on the
  decision's goroutine.
- `Server.Close` does not wait for a decision or an event call in
  progress. A decision that returns after Close answers nothing.

An Authorizer that is already safe for concurrent calls, as decisions for
TCP connections require, needs no change.

### `IOMetrics.OnIODropped` runs off the I/O receiving goroutine

Before v0.13.0 `OnIODropped` was called on the I/O endpoint's receiving
goroutine, once for every dropped datagram. From v0.13.0 it is called on a
goroutine of the endpoint's own, one call at a time:

- Drops of a reason that occur while a call is in progress or waits are
  reported by one later call, with the address of the latest drop. Count
  drops with `implicit.Endpoint.Stats` and `implicit.Connection.Stats`,
  which count every one, not by counting calls;
  `EndpointStats.DropReportsCoalesced` gives the drops reported together.
- `OnIODropped` may run after the datagram's connection received later
  data, and it may still run while `Close` returns: `Close` does not wait
  for a call in progress.

The `Metrics` documentation now shows a hook that does not block: a send
in a `select` with a `default` case that counts what it drops. A hook that
sends on a buffered channel without `default` blocks once the channel is
full; `OnIOSent` and `OnIOReceived` still run on the cyclic goroutines.
