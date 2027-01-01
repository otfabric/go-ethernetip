# Upgrading

What to check in an application when it moves to a release with changes
under "### Breaking" in RELEASE.md. Releases that are not listed need no
change.

## v0.27.0

The last deliberate breaks before the API is frozen
([ADR 0004](adr/0004-api-and-cli-freeze.md)). The compiler finds each of
them but the last two.

### `Close` takes no context; `Shutdown` does

`scanner.Scanner`, `scanner.IO` and `client.Conn` now have `Close() error` and
`Shutdown(ctx) error`, as the client, the server and the endpoint had:

```go
// before: _ = ioConn.Close(ctx)
_ = ioConn.Close()       // within WithCloseTimeout, 5 s by default
_ = ioConn.Shutdown(ctx) // within ctx too, and tells of code left running
```

`ioConn.Shutdown(ctx)` differs from the old `ioConn.Close(ctx)` in one point: when a
callback of yours did not return in time, it returns an error that matches
`ErrClosed`. `ioConn.Close()` does not. `client.Conn` is now also bounded by the
client's close timeout, when that is shorter than `ctx`.

`implicit.Connection.Close` returns an error. Code that passes it as a
`func()` wraps it: `defer` needs no change.

### Options that can fail, and one constructor

```go
ep, err := implicit.ListenConn(conn, opts...) // was implicit.NewEndpoint
lc, err := logix.New(c, opts...)              // was logix.NewClient
```

`implicit.WithCloseTimeout` with a duration that is not positive, and
`logix.WithMaxData` below 64 or another limit of `logix` below 1, are
`ErrInvalidOption`. They were ignored. An option of your own making, a
`func(*implicit.Endpoint)` or `func(*logix.Client)`, was never of use and no
longer compiles.

### Defaults are functions

```go
t := logix.StringTemplate()    // *logix.Template; was the variable logix.StringTemplate
id := server.DefaultIdentity() // was the variable server.DefaultIdentity
```

A program that changed the default identity for its servers passes its own with
`server.WithIdentity`.

### The transport classes of an EDS connection are a list

`eds.Connection.Classes()` takes the place of `Class()`, which returned the
lowest and did not say that there were others; an empty list takes the place of
-1.

Generated code has two functions, `Connection...Class0` and
`Connection...Class1`, for a connection that allows both classes. It had one,
for class 0. Generate again and name the class that the application wants: it
is class 0 that keeps the behaviour.

### `SetOutput` after the end, and the errors of `Scanner.Close`

The compiler does not find these two. `scanner.IO.SetOutput` returns
`ErrClosed` once the connection has ended for good, where it took the data and
sent it nowhere. While `Reconnect` opens the connection again, it takes the data
as before. `Scanner.Close` and `Shutdown` return the error of a Forward_Close
that the target refused or did not answer, where only the log had it.

## v0.21.0

### One source has a share of the server's sessions and connections

A source, an IPv4 address or an IPv6 /64, now holds at most a share of
each pool of the server, below the pool's total:

| Pool | Total | One source's share (default) | Beyond it |
|---|---|---|---|
| sessions | `WithMaxSessions` (64) | `WithMaxSessionsPerSource`, `max(1, total/8)` (8) | RegisterSession answers 0x0002, `LimitSessionsPerSource` |
| TCP connections, registered or not | 2 × `WithMaxSessions` + 16 (144) | an eighth, and at least one more than its sessions (18) | closed at accept, `LimitTCPConnectionsPerSource` |
| CIP connections | `WithMaxConnections` (128) | `WithMaxConnectionsPerOriginator`, `max(1, total/8)` (16) | Forward_Open answers 0x01/0x0113, `LimitConnectionsPerOriginator` |

`WithMaxConnectionsPerOriginator(0)` means the default, no longer no
limit. A share at or above its total (when the total is above 1) is
refused by `New` with `ErrInvalidOption`.

A deployment where many clients reach the server from one address (one
host, a NAT gateway, or an IPv6 /64) raises the shares, below the totals:

```go
srv, err := server.New(
	server.WithMaxSessions(64),
	server.WithMaxSessionsPerSource(48), // TCP share: 49
	server.WithMaxConnections(128),
	server.WithMaxConnectionsPerOriginator(96),
)
```

A test that opens more sessions or connections from loopback than a
share allows sets the shares the same way.

## v0.18.0

### `NewEndpoint` of `implicit` takes an `implicit.Conn`

A `*net.UDPConn` is a `Conn`: calls compile and behave as before. Code that
holds `NewEndpoint` as a value of the old function type changes the type of its
first parameter from `*net.UDPConn` to `implicit.Conn`. (Since
[v0.27.0](#v0270) the function is `ListenConn`.)

## v0.17.0

### `WithTLS` refuses `tls.Config.Rand`

`server.WithTLS` and `client.WithTLS` refuse a configuration with a `Rand`
(`ErrInvalidOption`); a server configuration that `GetConfigForClient`
returns with a `Rand` fails that handshake (`EventHandshakeFailed`).
crypto/tls reads `Rand` for records it writes after the handshake (with
TLS 1.2 CBC suites, alerts and close_notify included), on the library's
goroutines and on the caller of `Close`. Leave it unset; crypto/tls then
uses crypto/rand. `WithTLS` uses a copy of the configuration, taken when
the option is applied: set every field before it, as a later change no
longer reaches the connections:

```go
cfg := &tls.Config{Certificates: []tls.Certificate{cert}} // Rand unset
s, err := server.New(server.WithTLS(cfg))
```

### `scanner.IOConfig.OnInput` reports missed inputs

`OnInput` carries cyclic I/O and keeps its latest-value delivery. It now
gets the number of inputs a later one replaced since its previous call,
the way `implicit.Config.OnData` does; `IO.Superseded()` stays the
cumulative total:

```go
// v0.16.0
cfg.OnInput = func(data []byte, run bool) { use(data, run) }

// v0.17.0
cfg.OnInput = func(data []byte, run bool, missed uint64) {
	if missed > 0 {
		log.Printf("%d inputs superseded before this one", missed)
	}
	use(data, run)
}
```

### A value that waits at `Close` is delivered within the bound

`Assembly.OnWrite`, `implicit.Config.OnData` and `scanner.IOConfig.OnInput`
may get one more call while `Close` or `Shutdown` runs: the value that
waited behind the call in progress. Past the bound it is counted instead:

```go
_ = s.Shutdown(ctx)
log.Printf("OnWrite values not delivered: %d", asm.Discarded())
// implicit: conn.Stats().Discarded; scanner: io.Discarded()
```

The server's UDP security events still queued at `Shutdown` are reported
within the bound too, and the rest are counted in `DroppedEvents()`.

### Connection-end security events have a queue of their own

The security events of connections that ended (`EventCIPConnectionClosed`,
and `EventConnectionClosed`, `EventConnectionRefused`,
`EventHandshakeFailed` of a TCP connection that ended while the server
serves) no longer wait behind `ServerMetrics.OnConnectionClosed` and
`Metrics.OnDisconnect`: a hook that blocks delays none of them. Their
losses are counted in `DroppedEvents()`; `DroppedReports()` counts only
the metrics and log reports. A monitor that read the loss of those events
from `DroppedReports` reads both:

```go
log.Printf("security events dropped: %d, other reports dropped: %d",
	srv.DroppedEvents(), srv.DroppedReports())
```

### The scanner's Forward_Close runs off the caller of `Close`

`Scanner.Close`, `Scanner.Shutdown` and `IO.Close` send each Forward_Close
on a goroutine of the IO, all at once, within min(ctx, `WithCloseTimeout`);
past it the call is counted (`Abandoned`, `AbandonedRunning`) and
`IO.Close` returns an error naming the Forward_Close. A slow target that
must see its Forward_Close needs a larger close timeout:

```go
s, err := scanner.New(c, scanner.WithCloseTimeout(10*time.Second))
```

### The client refuses a connection attempt while an abandoned one runs

While a `WithDialer` `Dialer` (or TLS callback) abandoned past its bound
has not returned, or the reader of an ended session is still inside a
`WithDialer` connection's `Read` 100 ms after its `Close`, `Connect` and
reconnects fail at once with `ErrConnectFailed` and `ErrBusy`. Retry
later, and make the transport honour its context and `Close`:

```go
if err := c.Connect(ctx); errors.Is(err, ethernetip.ErrBusy) {
	time.Sleep(time.Second) // the abandoned attempt still runs; retry later
}
```

## v0.16.0

### `Shutdown(ctx)` is bounded by the close timeout

`Shutdown` of the server, `implicit.Endpoint`, `implicit.Connection`, the
scanner and the client waits for at most min(ctx, `WithCloseTimeout`).
An application that gave `Shutdown` a long context to wait for slow
application code sets the bound where the type is made:

```go
// Before: srv.Shutdown(ctx) with a 30 s ctx waited up to 30 s.
srv, err := server.New(server.WithCloseTimeout(30 * time.Second))
if err != nil {
	return err
}
// ...
ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
defer cancel()
if err := srv.Shutdown(ctx); err != nil {
	// err matches ethernetip.ErrClosed: application code was abandoned
	// past the bound; srv.Abandoned() counts it.
	log.Printf("shutdown: %v (abandoned %d, still running %d)", err, srv.Abandoned(), srv.AbandonedRunning())
}
```

The same holds for `implicit.WithCloseTimeout`, `scanner.WithCloseTimeout`
and `client.WithCloseTimeout`.

### `Close` or `Shutdown` from application code counts its own goroutine

A `Close` or `Shutdown` called from a handler, a callback or a hook no
longer waits for the goroutine it runs on, and counts it in `Abandoned`;
`Shutdown` then returns an error that matches `ethernetip.ErrClosed`.
Treat that error as success there:

```go
o.HandleService(0x4B, func(ctx context.Context, r *server.Request) cip.Response {
	if err := srv.Shutdown(ctx); err != nil && !errors.Is(err, ethernetip.ErrClosed) {
		log.Printf("shutdown: %v", err)
	}
	return cip.Response{}
})
```

### No "shutdown abandoned application code" log entry

Read the number from the error of `Shutdown`, or from `Abandoned()` and
`AbandonedRunning()`.

```go
if err := s.Shutdown(ctx); err != nil {
	log.Printf("shutdown: %v; abandoned %d, still running %d", err, s.Abandoned(), s.AbandonedRunning())
}
```

### The server writes its log entries on a goroutine of its own

Entries reach the logger after the call that made them returned, one at a
time; at most 256 wait, and the rest are counted
(`Server.DroppedLogEntries`). A test that reads the logger right after a
call waits for the entry instead:

```go
deadline := time.Now().Add(5 * time.Second)
for !rec.has("connection accepted") {
	if time.Now().After(deadline) {
		t.Fatal("no log entry")
	}
	time.Sleep(time.Millisecond)
}
```

### Delivery and report goroutines are waited for within the bound

`Close` and `Shutdown` now wait, within their bound, for a call in progress
of `Assembly.OnWrite`, `implicit.Config.OnData`, `scanner.IOConfig.OnInput`,
`IOMetrics`, the server's `WithSecurityEvents` and `ServerMetrics` reports
and its UDP discovery decisions, and count it in `Abandoned` past the bound.
A callback that blocks makes `Close` take up to its bound; to shorten it,
lower the bound:

```go
s, err := server.New(server.WithCloseTimeout(500 * time.Millisecond))
```

### The scanner reports `StateDisconnected` on the IO's goroutine

`OnState(StateDisconnected)` of `IO.Close` and `Scanner.Close` no longer
runs on the caller of `Close`. Code that set a variable in `OnState` and
read it right after `Close` synchronises instead:

```go
disconnected := make(chan struct{}, 1)
cfg.OnState = func(s ethernetip.State, err error) {
	if s == ethernetip.StateDisconnected {
		select { // a timeout and Close may both report it
		case disconnected <- struct{}{}:
		default:
		}
	}
}
// ...
_ = ioConn.Close() // the *scanner.IO
<-disconnected
```

### The client's state handler runs on a goroutine of the client's

`Connect` may return before the handler heard of `StateConnected`, and a
request that saw the loss of the session before the handler heard of it:

```go
up := make(chan struct{}, 1)
c, err := client.New(addr, client.WithStateHandler(func(s ethernetip.State, _ error) {
	if s == ethernetip.StateConnected {
		select {
		case up <- struct{}{}:
		default:
		}
	}
}))
if err != nil {
	return err
}
if err := c.Connect(ctx); err != nil {
	return err
}
<-up
```

### The client bounds what the application supplies

- A `Dialer` or TLS callback that ignores its context no longer holds
  `Connect`: it fails after the context (capped by `WithTimeout`) plus
  100 ms with `ErrConnectFailed` and `ErrTimeout`. Honour the context:

  ```go
  type dialer struct{ d net.Dialer }

  func (x *dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
  	return x.d.DialContext(ctx, network, addr) // returns when ctx ends
  }
  ```

- A `WithDialer` connection that is not a `*net.TCPConn` must honour its
  write deadline: a `Write` that overruns it by more than 100 ms ends the
  session.
- `WithTLS` refuses `Renegotiation`; leave it at its zero value,
  `tls.RenegotiateNever`:

  ```go
  cfg := &tls.Config{ServerName: "plc.example", RootCAs: pool} // Renegotiation unset
  c, err := client.New(addr, client.WithTLS(cfg))
  ```

### `server.UseListeners`: connection methods are bounded

The listener given to `UseListeners` and the connections it returns are
application code: their methods run inside the accounting, `Close` and
`Shutdown` wait for them within their bound and count them past it, and
their `Close` runs on a goroutine of the server's, never on the caller of
`Shutdown` or `Disconnect`. They must honour deadlines and return from
`Read` and `Write` once closed; a method that panics ends its connection.

An address of the listener's own type (not `*net.TCPAddr`) is reported as
a copy of its network and text, so match on those, not on the type:

```go
srv, _ := server.New(server.WithSecurityEvents(func(e server.SecurityEvent) {
	// Before v0.16.0: a, ok := e.Peer.Remote.(myAddr)
	if e.Peer.Remote != nil && e.Peer.Remote.Network() == "myproto" {
		peerID := e.Peer.Remote.String()
		_ = peerID
	}
}))
```

`Server.Addr` returns the listener's address as it was when
`UseListeners` was called.

### Since v0.15.3: connection ends are reported on the report lane

v0.15.3 made the end reports of a TCP connection and of its Class 3
connections asynchronous on the server's report lane (RELEASE.md, v0.15.3,
Breaking): one call at a time, at most 64 waiting, those beyond dropped and
counted. An application that counts connections from these calls reads
that count:

```go
if dropped := srv.DroppedReports(); dropped > 0 {
	log.Printf("%d connection reports dropped; open connections may be undercounted", dropped)
}
```

### Code for the v0.13.0 to v0.15.0 changes

v0.15.0, `implicit`: `SetProduced` replaces the `Produce` field of
`Config`, which v0.15.0 removed, and `OnData` reports what it missed:

```go
// Before (v0.14.0):
//	cfg.Produce = func() ([]byte, bool) { return current(), true }
//	cfg.OnData = func(data []byte, run bool) { use(data, run) }
cfg.OnData = func(data []byte, run bool, missed uint64) {
	if missed > 0 {
		log.Printf("%d datagrams replaced before delivery", missed)
	}
	use(data, run)
}
conn, err := ep.Open(cfg)
if err != nil {
	return err
}
// Whenever the data changes:
if err := conn.SetProduced(current(), true); err != nil {
	return err
}
```

v0.15.0 and v0.14.0, a bounded `Close` and `Shutdown(ctx)`:

```go
// Before: Close waited for application code without a bound.
if err := c.Close(); err != nil { // bounded by WithCloseTimeout
	return err
}
// To choose the bound per call (at most the close timeout from v0.16.0):
ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
defer cancel()
err := c.Shutdown(ctx) // matches ethernetip.ErrClosed when it abandoned code
```

v0.14.0, the client's state handler hears of `StateConnecting` after the
attempt started, and dropped packets are coalesced:

```go
c, err := client.New(addr,
	client.WithStateHandler(func(s ethernetip.State, err error) {
		log.Printf("state %v: %v", s, err) // StateConnecting, then StateConnected or StateDisconnected
	}),
	client.WithMetrics(m), // OnDecodeError is called once per reason, with a count
)
```

v0.13.0, `logix.TagServer.CheckRead` runs without the database's lock, as
`CheckWrite` does; a check that reads other tags calls the TagServer:

```go
ts := logix.NewTagServer()
ts.CheckRead(func(name string) cip.GeneralStatus {
	// The TagServer's own methods may be called here.
	if _, err := ts.Get("Interlock"); err != nil {
		return cip.StatusObjectStateConflict
	}
	return cip.StatusSuccess
})
```

v0.13.0, I/O `Assembly.OnWrite` and `IOConfig.OnInput` run on a delivery
goroutine and get the latest data:

```go
var mu sync.Mutex
var last []byte
asm.OnWrite(func(data []byte, run bool) {
	mu.Lock()
	last = append(last[:0], data...) // data is only valid during the call
	mu.Unlock()
})
```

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
