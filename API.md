# Public API

The full reference is on [pkg.go.dev](https://pkg.go.dev/github.com/otfabric/go-ethernetip).
This page lists the entry points with their concurrency, ownership and
timeout rules.

## Conventions

- **Contexts**: every network call takes a `context.Context`. Request
  waits end at the earlier of the context's deadline and the client's
  `WithTimeout` (5 s by default). A cancelled context returns
  `context.Canceled`; a deadline returns an error matching
  `ethernetip.ErrTimeout`.
- **Concurrency**: `client.Client`, `client.Conn`, `scanner.Scanner`,
  `scanner.IO`, `server.Server`, `server.Assembly`, `server.StandardObject`,
  `implicit.Endpoint`, `implicit.Connection`, `logix.Client` and
  `logix.TagServer` are safe for concurrent use. Codec values (`cip.Request`,
  `cip.Path`, ...) are plain values.
- **Callbacks** (`OnWrite`, `OnInput`, `OnData`, `OnState`, `OnTimeout`,
  request handlers, metrics, state handlers) run on library goroutines:
  they must not block, and slices passed to them are valid only during the
  call. None runs on a goroutine that receives or reads for more than one
  peer or connection, or on an I/O connection's cyclic goroutine but
  `OnTimeout`, which runs once it ended. `OnData`, `OnTimeout`, `OnInput`,
  `OnState`, a server's request handlers and the client's state handler
  may call the methods of the object that calls them, `Close` included. A
  `Close` called from such a callback returns without waiting for the
  goroutine it runs on; it waits for the others. A `Close` on another
  goroutine waits for a callback in progress within its bound
  (`WithCloseTimeout`), and past it counts it (`Abandoned`), except
  `OnState` on the caller of `Open` or `Close`. `OnWrite` for I/O data, `OnInput` and `OnData` run on a
  delivery goroutine of their assembly, `IO` or connection, with the
  latest data: data that arrives meanwhile replaces data not yet
  delivered, which is counted (`Assembly.Superseded`, `IO.Superseded`,
  `implicit.Stats.Overwritten` and `OnData`'s `missed`); `Close` still
  delivers the data that waits, after the call in progress and within its
  bound, and nothing is delivered after it returned. The calls of `OnWrite`
  for the explicit requests of two sessions may overlap.
  An I/O connection sends the data of `implicit.Connection.SetProduced`
  (`IO.SetOutput` on a scanner); `implicit.Stats.Repeated` counts the
  productions without new data. A
  callback that does not return normally is logged at Error
  level with its stack ([OBSERVABILITY.md](OBSERVABILITY.md)), and the
  library goes on as the callback's documentation states; a request
  handler's request is answered with general status 0x10.
- **Ownership**: byte slices returned by decoders alias their input unless
  documented otherwise; values returned by clients (`Response.Data`,
  attribute values) are owned by the caller. Per surface:

  | Surface | Data | Owned by | Test |
  |---|---|---|---|
  | `cip.DecodeRequest`, `cip.DecodeResponse`, `cip.Reader.Bytes`, `encap.Decode`, `encap.DecodeCPF`, `implicit.Decode`, `implicit.SplitPayload` | the decoded data | borrowed: aliases the input | the packages' decoder tests |
  | `encap.ReadPacket` | the packet's data | borrowed: aliases the returned buffer, which the caller may pass back | `encap` tests |
  | `client.Client.Do`, `client.Client.GetAttributeSingle` and the other requests; `client.Conn` (Class 3); `logix.Client.Read` | the reply's data | the caller: a copy, not changed by later requests | `TestResponseDataOwned` (client) |
  | `scanner.IO.Input`, `server.Assembly.Data` | the last data | the caller: a copy | `TestInputOwned`, `TestAssemblyDataCopied` (server) |
  | `scanner.IO.SetOutput`, `server.Assembly.SetData`, `implicit.Connection.SetProduced` | the data given | copied: the caller may reuse its slice | `TestAssemblyDataCopied`, `TestSetProducedCopies`, `TestSetOutputCopies` |
  | `scanner.IOConfig` (`ConfigData`, `Output`, `Key`, `OutputFormat`, `Reconnect`) | the configuration given to `Open` | copied: a reopening sends what `Open` was called with | `TestOpenCopiesItsConfiguration` |
  | `client.WithRoute`, `client.ConnectionOptions.Path` | the path given | borrowed for the life of the client or connection: do not change it | |
  | `implicit.Config.OnData`, `scanner.IOConfig.OnInput`, `server.Assembly.OnWrite` | the data | borrowed for the call: copy what you keep | `TestOnDataBorrowed`, `TestOnInputBorrowed` |
  | `server.Object.ServeCIP` (`Request.Data`), `server.Attribute.Set` | the request data | borrowed until the handler returns: it aliases the session's read buffer | `TestSetDataLifetime` |
  | `server.SecurityEvent`, `server.Operation` (`ForwardOpen`, configuration data), `client.RefusedError.Path` | the event or decision data | the callee: a copy | the server's and client's security tests |
- **Closing**: everything with a `Close` must be closed; see
  [Lifecycle](#lifecycle).
- **Options**: an option of a client, server, scanner, endpoint or
  `logix.Client` with a value that it cannot have is an error of the
  constructor (`ErrInvalidOption`), and is not ignored.
- **Interfaces**: an interface that applications implement (`Metrics` and the
  others of the root package, `client.Doer`, `implicit.Conn`, `server.Object`)
  gets no further method. What is new comes as an optional interface beside it,
  as `IODropConnMetrics` beside `IOMetrics`.

## Lifecycle

`client.Client`, `client.Conn`, `server.Server`, `scanner.Scanner`,
`scanner.IO`, `implicit.Endpoint` and `implicit.Connection` all have
`Close() error`, and so are an `io.Closer`, and `Shutdown(ctx) error`:

| | |
|---|---|
| What ends | New use fails with `ErrClosed`, and so does what is in progress. Nothing is delivered to the application once the call returned |
| The target | `Conn`, `IO` and `Scanner` send a Forward_Close for what is open; `Client` sends UnRegisterSession. The object is closed whatever the target answers |
| The bound | `Close`: the close timeout of the owner (`WithCloseTimeout` of the client, server, scanner or endpoint; 5 s by default). `Shutdown`: that or the end of `ctx`, whichever is first. Past it the library still waits for its own work, and no longer for code of the application |
| Called again | The first call does the work. A later `Close` or `Shutdown`, in any mixture, waits for the first to return and then returns nil. When its own bound ends before that, it returns an error that matches `ErrClosed` and `context.DeadlineExceeded` (or `context.Canceled`) |
| Called from a callback | Allowed. The first call does not wait for a goroutine that may be its caller, and counts it as abandoned; a later call returns nil at once |
| The error of `Close` | What could not be done: a Forward_Close without success, a socket that did not close. Code of the application that was left running is no error of `Close`; `Abandoned` counts it, and `AbandonedRunning` what of it still runs |
| The error of `Shutdown` | That of `Close`, and when goroutines were abandoned also one that matches `ErrClosed` and the error of the bound, with their number. From a callback there is no error of a bound |
| Ended by the peer | After a timeout or the loss of the session, `Close` and `Shutdown` of a `Conn` or `IO` send nothing and return nil |

`Client`, `Conn`, `IO` and `implicit.Connection` have `Done`, closed when they
have ended; the first three also have `Err`, with the reason. A `Client`
outlives its sessions, so its `Done` closes only with the application's
`Close`. A `Conn` ends with the session it was opened in. Nothing tells a
client of a target that dropped only that one connection: the next request
fails.

## Root package `ethernetip`

| Symbol | |
|---|---|
| `ErrClosed`, `ErrNotConnected`, `ErrConnectFailed`, `ErrConnectionLost`, `ErrTimeout`, `ErrProtocol`, `ErrSession`, `ErrBusy`, `ErrUnsupported`, `ErrInvalidOption`, `ErrRefused`, `ErrCallbackExited` | sentinels ([ERRORS.md](ERRORS.md)) |
| `CIPError`, `EncapError`, `StatusOf` | the peer's answers |
| `Logger`, `FieldLogger`, `ContextLogger`, `NopLogger`, `NewStdLogger`, `NewSlogLogger`, `NewSlogFieldLogger` | logging ([OBSERVABILITY.md](OBSERVABILITY.md)) |
| `Metrics`, `NopMetrics`, `RequestMetrics`, `ServerMetrics`, `IOMetrics`, `IODropConnMetrics`, `ConnectionInfo` | metrics |
| `State` | disconnected, connecting, connected, timed-out |

## `client`

| Symbol | |
|---|---|
| `New(addr, opts...)`, `Dial(ctx, addr, opts...)` | a client of a target (port 44818, 2221 with TLS) |
| `WithTimeout`, `WithRoute`, `WithMaxPending`, `WithMaxPacket`, `WithAutoReconnect`, `WithOriginator`, `WithTLS`, `WithDialer`, `WithLogger`, `WithMetrics`, `WithStateHandler` | options |
| `WithAllowedCommands`, `WithAllowedServices`, `WithAllowedConnections` | local allow-lists of the encapsulation commands, CIP services and connection paths the client sends; a refusal is a `*RefusedError` (`List`: `ListCommands`, `ListServices`, `ListConnections`; `Command`, `Service`, `Path`, `Err`) that matches `ErrRefused`, nothing sent ([SECURITY.md](SECURITY.md#application-defined-enforcement)) |
| `WithSecurityEvents(func(SecurityEvent))` | the refusals, failed TLS handshakes and malformed packets as typed facts: `SecurityEvent` (`Kind` `EventRefused`, `EventHandshakeFailed` or `EventMalformed`, `Target`, `Session`, `ConnID`, `Count`, `Err`) ([OBSERVABILITY.md](OBSERVABILITY.md#security-events)) |
| `Client.Connect`, `Close`, `Shutdown`, `Done`, `Err`, `State`, `Session`, `Addr`, `RemoteAddr`, `LocalAddr` | session; `Done` and `Err` say when and why the client ended (its first `Close`) |
| `Client.TLS()` | the TLS state of the session (`*tls.ConnectionState`, a copy; nil without TLS or a session): the target's certificate is verified when `VerifiedChains` is not empty ([SECURITY.md](SECURITY.md#tls)) |
| `Client.Do`, `DoRoute` | any explicit request (`cip.Request` → `cip.Response`) |
| `GetAttributeSingle`, `SetAttributeSingle`, `GetAttributesAll`, `SetAttributesAll`, `GetAttributeList`, `Reset`, `Identity`, `MultipleService`, `ResponseError` | services |
| `ListIdentity`, `ListServices`, `ListInterfaces` | over the session |
| `ForwardOpen`, `ForwardClose`, `NewTriad`, `NewConnectionID` | Connection Manager |
| `OpenConnection(ctx, ConnectionOptions)` → `*Conn` | Class 3; `Conn.Do`, the same service helpers, `Info`, `Options`, `Done`, `Err`, `Close`, `Shutdown`. `ConnectionOptions.NegotiateSize` follows the target's refusals: 0x08 to a Large_Forward_Open → Forward_Open of at most 511 octets; 0x0109/0x0127/0x0128 name the largest size accepted (both directions, O->T, T->O) → the largest size within every limit named, when smaller; at most `MaxOpenAttempts` (4). `Conn.Options` reports the size and service the connection opened with. `Conn.Do` refuses (`ErrInvalidOption`, nothing sent) a request larger than the connection size less the 2-octet sequence count |
| `Doer` | `Do(ctx, cip.Request)`: `*Client` and `*Conn` |
| `Discover(ctx, DiscoverOptions)`, `ListIdentity(ctx, addr)`, `Device` | UDP discovery; `DiscoverOptions.Listener` (a `PacketListener`, such as `*net.ListenConfig`) supplies the socket |

## `scanner`

| Symbol | |
|---|---|
| `New(client, opts...)` with `WithLocalAddr`, `WithEndpoint`, `WithLogger`, `WithMetrics` | a scanner of the client's target |
| `Scanner.Open(ctx, IOConfig)` → `*IO`; `Scanner.Close`, `Shutdown`, `Endpoint` | I/O connections |
| `IOConfig` | instances, sizes, RPIs, floors on the O->T API (`OTAPIDivisor`, `MinOTAPI`), formats, class 0, multicast and its interface (`MulticastInterface`), timeout multiplier, large, key, `Reconnect`, `OnInput`, `OnState` |
| `IO.SetOutput`, `SetRun`, `Input`, `State`, `Err`, `Done`, `Info`, `Stats`, `Close`, `Shutdown` | one connection |

## `server`

| Symbol | |
|---|---|
| `New(opts...)` | a target with the standard objects |
| `WithIdentity`, `WithIOAddress`, `WithSlot`, `WithMaxSessions`, `WithMaxSessionsPerSource`, `WithMaxConnections`, `WithMaxConnectionsPerOriginator`, `WithMaxPacket`, `WithInactivityTimeout`, `WithRPIRange`, `WithRunIdleHeader`, `WithDiscoveryDelay`, `WithInterface`, `WithResetHandler`, `WithTLS`, `WithLogger`, `WithMetrics` | options |
| `ListenAndServe`, `Listen` + `Serve`, `UseListeners`, `Close`, `Shutdown`, `Addr`, `UDPAddr`, `IOAddr` | lifecycle |
| `AddAssembly` → `*Assembly` (`SetData`, `Data`, `Run`, `OnWrite`, `Superseded`, `Size`, `Kind`, `Instance`); `Assembly(instance)` | assemblies |
| `RegisterObject`, `Object`, `Classes`, `HandleSymbols`, `Identity`, `SetIdentityStatus`, `Sessions`, `Connections`, `IOStats` | objects and state |
| `WithAuthorizer(Authorizer)`, `Operation`, `OperationKind` (`OpConnection`, `OpRegisterSession`, `OpDiscovery`, `OpRequest`, `OpForwardOpen`, `OpForwardClose`), `ConnectionRequest`, `Ownership`, `RefusalError`, `ErrDecisionEnded`; `Peer`, `PeerOf`, `Request.Peer`; `Disconnect`, `CloseConnection`; for a request handler `DropReply`, `EndConnection` | application-defined decisions and ending what they granted ([SECURITY.md](SECURITY.md)) |
| `WithSecurityEvents`, `SecurityEvent`, `SecurityEventKind`, `Limit` | security events ([OBSERVABILITY.md](OBSERVABILITY.md)) |
| `Object`, `SymbolHandler`, `Request`, `NewObject` → `*StandardObject` (`AddInstance`, `RemoveInstance`, `Instance`, `SetClassAttribute`, `HandleService`), `Instance.SetAttribute`, `Attribute`, `ServiceFunc` | the object model ([docs/OBJECTS.md](docs/OBJECTS.md)) |

## `logix` (vendor specific)

`New(doer, opts...)` with the `ClientOption`s `WithMaxData`,
`WithMaxTagListReplies`, `WithMaxTagListData`, `WithMaxTemplateReplies` and
`WithExternalAccess` → `*Client` with `Read`, `Write`, `WriteBit`,
`ReadMany`, `ListTags`, `Kind`, `Template` (a copy), `DecodeStruct`, `ProgramName`;
`Browse` → `BrowsedTag` with its `TagKind` (`KindAtomic`, `KindStruct`,
`KindPredefined`, `KindRestricted`, `KindModule`, `KindProgram`,
`KindSystem`) and, with `WithExternalAccess`, its `ExternalAccess`
(`AccessReadWrite`, `AccessReadOnly`, `AccessNone`, `AccessUnknown`);
`ReadChangeMark` → `ChangeMark`, `CheckChanges`, `Refresh`;
`ReadTags` (`TagRead` → `Result`), `WriteTags` (`TagWrite` →
`WriteResult`), `Outcome` and `OutcomeOf` (`OutcomeWritten`,
`OutcomeRefused`, `OutcomeNotSent`, `OutcomeUnknown`), `Poll` → `Round`;
`Bind[T]` → `*Binding[T]` (`Tag`, `Read`, `Write`, `WriteMembers`) with the
`BindOption`s `ByMember`, `WithoutChangeCheck` and `WithoutAccessCheck`;
`BindReadOnly[T]` → `*ReadBinding[T]` (`Tag`, `Read`); and the
types `Timer`, `Counter` and `Control` for the predefined structures, and
`StringTemplate()`; the errors `ErrTagName`,
`ErrType`, `ErrMismatch` (`MismatchError`), `ErrAccess`, `ErrChanged`,
`ErrNoChangeMark` and `ErrOutcomeUnknown`;
`ParseTag`; `Value` (`Int`, `Uint`, `Float`, `Bool`, `Text`) with `Ints`,
`Uints`, `Floats`, `Strings`; `Template`, `Member`, `Field`, `SymbolType`;
`NewTagServer(WithProgramName, WithMaxReply)` with `AddTag`,
`AddStructTag`, `AddTemplate`, `AddAlias`, `Get`, `Set`, `SetAll`,
`CheckAll`, `SetAllAt`,
`SetAccess`, `SetMemberAccess`, `SetAllMemberAccess`, `SetConstant`, `Replace`, `ChangeMark`,
`OnWrite`, `CheckRead`, `CheckWrite`, `Intercept` with its `TagRequest`,
`Attach`. See
[docs/LOGIX.md](docs/LOGIX.md).

## `eds`

`Parse`, `ParseString`, `File` (`Section`, `Device`, `Params`,
`Assemblies`, `Connections` with their `Classes`, `Format`), `Validate`, `Issue`, `Build`,
`Spec`, `GenerateGo`, `GenerateOptions`, `ParseEPATH`, `FormatEPATH`,
`MaxAssemblySize`. See
[docs/EDS.md](docs/EDS.md).

## `l5x` (vendor specific)

`Parse(reader, WithLimits)` → `Project` (`Complete`, `Type`, `TypeKind`,
`Program`, `Tag`, `Lookup`) with its `Source`, `Controller`, `DataType`,
`Member`, `Program`, `Tag` (`TagKind`, `Usage`, `Access`, `Flag`),
`Component`, `Exclusion` (with the `Excluded...` codes, all in `ExclusionCodes`), `Skipped` and `Problem`
(`ProblemCodes` has all codes and says which leave a declaration open, `Problem.Unresolved` one of them); `Reference` (`Name`,
`Writable`); `Value` (`Bool`, `Int`, `Uint`, `Real`, `Str`, `Member`) with
its `State` (`NotGiven`, `Given`, `Partial`, `NotUnderstood`) and `Item`;
`Limits`, `DefaultLimits`; the errors `ErrSyntax`, `ErrUnsupported`,
`ErrInvalid`, `ErrLimit`, `ErrNotFound`, `ErrUnresolved` and `Error`. It
does no network I/O. A `Project` is not changed after `Parse`: concurrent
reads are safe while nobody changes it. See [docs/L5X.md](docs/L5X.md).

## `logixproject` (vendor specific)

`Compare(required, actual)` and `CompareController(ctx, logixClient,
required)` → `Report` (`Outcome`, `Declarations`, `Additional`;
`Declaration`, `OutcomeAccepting` with an `Acceptance` each) with its
`Declaration` (`DeclarationKind`, `Needs`), `Addition`, `Reason` (`Member`,
`Exclusion`, `Required`, `Actual`) and the `Code...` constants, all in
`ReasonCodes`; `Outcome` (`Indeterminate`,
`Compatible`, `Incompatible`, `Excluded`). `Fingerprint`,
`FingerprintSelection`, `WriteSchema`, `WriteSelection`, `SchemaVersion`;
`ErrNoSelection`. `GenerateGo(project, GenerateOptions)` → Go source with
data types and bindings. `CompareController` only reads, and drops the tag list and
templates that the client holds. See [docs/L5X.md](docs/L5X.md#comparison).

## `logixsim` (vendor specific)

`New(project)` → `Controller` (`Report`, `Tags`, `Attach`, `Identity`,
`Play`, `Inject`, `Load`); `Fault` with its `FaultKind`, and `Injected`
(`Hits`, `Remove`); `Report` with its `Finding` (`FoundKind`) and the `Code...`
constants, all in `FindingCodes`; `Layouts(project)` → `Layout` with the
`Rule` IDs used, `Rules` has them all with their evidence; `Scenario`,
`Step`; `Player` (`Advance`, `Run`, `Now`). A `Controller`, a `Player` and an
`Injected` are safe for concurrent use. See
[docs/L5X.md](docs/L5X.md#simulated-controller).

## `logixsnapshot` (vendor specific)

`Take(ctx, doer, Options)` → `Snapshot` (`Write`, `Tag`) with its
`Controller`, `Project`, `Type`, `Member`, `Tag` (`State`), `TagProject`,
`Value` and `Unreadable` (the `Code...` constants); `Parse(reader)`;
`Compare(before, after)` → `Report`, or an error for a snapshot that
`Write` refuses (`Outcome`, `Schema`, `Values`,
`Relation` for the identity and the project), `TagReport`, `TypeReport`,
`Difference` (the `Diff...` constants); the errors `ErrFormat`, `ErrVersion`
and `ErrLimit`, the limits `MaxFile`, `MaxTags`, `MaxTypes`, `MaxMembers` and
`MaxValues`, `Format` and `Version`. `Take` sends reads only. A `Snapshot` is
not changed by any function here. See [docs/SNAPSHOT.md](docs/SNAPSHOT.md).

## Codecs: `cip`, `encap`, `implicit`

`cip`: `Reader` and `Append*`, `Path` and its segments, `ParsePath`,
`ParseRoute`, `Request`, `Response`, `EncodeMultipleService`,
`SplitMultiple`, `ForwardOpen`, `ForwardOpenReply`, `ConnectionFailure`,
`ForwardClose`, `UnconnectedSend`, `NetworkParams`, `TransportTrigger`,
`Ticks`, `ConnectionTimeout`, `Identity`, and the generated catalog
(`Class...`, `Service...`, `Status...`, `ConnStatus...`, `Type...`,
`DeviceType...`, `VendorName`).

`encap`: `Header`, `Packet`, `Decode`, `ReadPacket`, `Command`, `Status`,
`Item` and `AppendCPF`/`DecodeCPF`, `RRData`, `Register`, `Sockaddr`,
`IdentityItem`, `ServiceItem`, `SequencedAddress`, `ConnectedAddress`.

`implicit`: `Message`, `Decode`, `Payload`, `AppendPayload`, `SplitPayload`,
`Format`, `SeqNewer`; `Listen`/`ListenConn` → `*Endpoint` (`WithMulticastInterface`; `Open` →
`*Connection`, `LocalAddr`, `Consumes`, `Stats` → `EndpointStats`, `Close`, `Shutdown`);
`Conn` (`ReadFromUDPAddrPort`, `WriteToUDPAddrPort`, `LocalAddr`, `Close`)
and `MulticastConn` (`JoinGroup`, `LeaveGroup`, `SetMulticastInterface`),
the socket `ListenConn` serves; `Config`,
`Stats`; the drop reasons `DropMalformed`, `DropUnknownConnection`,
`DropWrongSource`, `DropWrongSize`, `DropOldSequence`.

## Stability

The API is v0: it may change in minor versions until v1.0.0, with every
change in [RELEASE.md](RELEASE.md).
