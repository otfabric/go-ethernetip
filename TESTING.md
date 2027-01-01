# Testing

Tests need nothing but Go. Clients, scanners and servers run against each
other over loopback TCP and UDP; no mocks stand in for the network.

| Suite | Where | What it shows | Run |
|---|---|---|---|
| Unit | each package | codecs with known vectors and round trips, every error path, option validation, object behaviour, scripted peers for protocol violations | `make test` |
| End to end | `e2e/` | client, scanner and server against each other: identity, discovery, attributes, errors, Multiple Service Packet, routing, Class 3, TLS, Class 0 and Class 1 exchange, configuration data, multicast with a listen-only connection, several adapters on one scanner endpoint, refusals, timeouts and recovery, Logix tags, structures and bits through the emulation | `make e2e`; also part of `make test` |
| Chaos | `e2e/chaos_test.go`, `e2e/monkey_test.go`, `implicit/chaos_test.go` | TCP proxy that splits, delays, corrupts and kills connections; UDP faults (drop, duplicate, reorder, blackout) injected at the I/O endpoint; forged and replayed I/O datagrams; a chaos monkey: workers mixing explicit, Class 3, Logix and Class 1 operations and client churn at random through the faulty proxy, checking every answer and the state afterwards (`ETHERNETIP_MONKEY_DURATION`, default 3 s) | `make chaos` |
| Stress and parallel | `e2e/stress_test.go` and the packages | many clients, shared sessions with requests in flight, session and connection limits under contention, concurrent Forward_Open/Close, reconnection storms, shutdown under load, random cancellation | `make stress` |
| Leaks | `e2e/main_test.go`; `main_test.go` of `client`, `server`, `implicit`, `scanner` | after the whole e2e suite: no goroutine and no file descriptor left; after the tests of each of the four packages: no goroutine left that runs code of the module and did not exist before the tests (stacks compared, `internal/testenv`); no `Close` or `Shutdown` that joined a goroutine in the library's own code for 1 s past its bound (`workers.SetOverrunHook`, `TestRunLeakChecked`, `TestOverrunReported`) | `make test` |
| Fuzz | `*_fuzz_test.go`, `eds/fuzz_test.go`, `internal/capture/fuzz_test.go`, `l5x/fuzz_test.go`, `logix/fuzz_test.go`, `logixproject/fuzz_test.go`, `logixsim/fuzz_test.go`, `logixsnapshot/format_test.go`, `logixsnapshot/contract_test.go` | the decoders of EPATH (padded and packed), CIP requests and responses, Multiple Service Packet, Forward_Open and Forward_Close with their replies, connection parameters, the text of paths and routes, connection failures, Unconnected_Send, identity, the encapsulation header, packets and stream, CPF, its fixed items, I/O datagrams and payloads, EDS files and their EPATHs, capture files, L5X files (and the comparison of a project with itself, and its simulated controller), Logix templates and read replies, snapshots of Logix tags (what is read, and what a program writes) and the text of their values; the client's handling of reply streams; the server's handling of request streams and of Logix requests: every input is decoded or refused with an error, and decodes back to itself where the format has a round trip | `make fuzz` runs every `Fuzz` function it finds (`go test -list`); CI: 10 s each per pull request, 10 min each nightly |
| Allocation budgets | `cip/budget_test.go`, `encap/budget_test.go`, `implicit/budget_test.go`, `eds/limits_test.go`, `l5x/budget_test.go`, `logixsnapshot/budget_test.go`, `server/budget_test.go`, `logix/hostile_test.go` | what one call allocates at the documented limits, with the largest counts and sizes the fields can state, averaged per call as `testing.AllocsPerRun` does (`testenv.PerCall`: GOMAXPROCS 1, a call not counted, no other goroutine of the module running), against a budget derived from what the code must hold: decoders within 16 octets per input octet plus 64 KiB; CPF and I/O datagrams within twice the slice of `encap.MaxItems` items plus 1 KiB for an error; `ReadPacket` within twice the header and its limit, and 1 KiB with a buffer large enough; `eds.Parse` within six times the file size limit plus four times the sections, entries and fields it may hold (243 MiB on a 64-bit platform); `l5x.Parse` within 96 octets per octet of the file, whatever it is made of, and nothing for dimensions a file only states; `logixsnapshot.Parse` within 192 octets per octet of the file, likewise; the handling of a request whose reply exceeds its budget within four times that budget plus the attribute value that exceeds it; a Logix template decode within 64 MiB (`logix/hostile_test.go` measures one call) | `make test` |
| Benchmarks | `cip`, `encap`, `implicit`, `e2e` | codec throughput and allocations; request latency, throughput, Class 3, fragmented Logix reads | `make bench` |
| Recorded traffic | `*/capture_test.go`, `internal/capture`, [testdata/captures](testdata/captures/README.md) | 24 committed captures (32 MB, about 206,000 messages) of a 1756-L63 and a 1756-L61 ControlLogix, a 1756-ENBT/A, a Micro850, a MicroLogix 1400 and unidentified targets: every message decodes and encodes back byte for byte; the client and the Logix client against the recorded replies (a request no recorded originator sent fails); the server and the Logix emulation against the recorded requests (the devices' answers byte for byte, known differences pinned); Class 1 datagrams; truncations, malformed variants and 300 seeded mutated streams. `TestExcerptsMatchSources` compares three excerpts with their source files and is skipped unless `ETHERNETIP_LOCAL_CAPTURES` names a directory with them ([how](testdata/captures/README.md#excerpts)); CI does not set it | `make test` |
| Documented code | `docs_test.go`, `examples/examples_test.go` | every Go fragment of the README and of `docs/` (without `upgrading.md`) type-checks against the module; the versions and the pass counts that the README states are those of the last interop run; the examples that need no device print what they should | `make test` |
| Interop | `interop/` (build tag `interop`) | the library against thirteen independent implementations, in the roles each has; EtherNet/IP over TLS against OpenSSL in both roles and Wireshark's dissector (`interop/tlspeers`: needs `openssl` and `tshark`, skips without them unless `ETHERNETIP_REQUIRE_TLS_PEERS` is set) | `make interop` (Docker); `go test -tags interop ./interop/tlspeers` |
| Previous release | `interop/previous` (build tag `interop`) | this commit against the last released version of the library, built from the module proxy (`ETHERNETIP_PREVIOUS_VERSION` names another), as originator and as target: identity, attributes, Multiple Service Packet, Class 3, Class 1 I/O with its run bit, tags, structures and the tag list. It finds a change on the wire that both of our sides make together; it is no independent evidence | part of `make interop`; `go test -tags interop ./interop/previous` (no Docker) |

## Rules

- Every test passes with `-race`, repeatedly (`-count=10` for new ones).
- A test that waits polls a condition with a deadline; it does not sleep a
  fixed time for something to happen.
- Chaos tests use seeded randomness and print the seed on failure;
  `ETHERNETIP_CHAOS_SEED=<seed> make chaos` repeats a run;
  `ETHERNETIP_MONKEY_DURATION=10m` soaks the chaos monkey.
- Multicast tests over loopback skip, saying so, where the system does not
  deliver multicast on the loopback interface.
  `ETHERNETIP_REQUIRE_MULTICAST=1` turns that skip into a failure; the CI job
  "Coverage gate" sets it.
- Coverage is measured across the library packages together (`make
  coverage`: `-coverpkg` over every library package, so that the e2e suite
  counts for the packages it exercises) and must be at least 90%
  (`make coverage-check`, CI job "Coverage gate"), and so must each package
  (`make coverage-pkg-check`, `COVER_PKG_MIN`). Not counted: the
  examples, `internal/cmd` (generators and the interop node), the
  test helper `internal/testenv`, the generated sample package
  `eds/internal/sampledevice` and `logixproject/internal/sampleproject` (tested, but generated), the interop suite,
  and the capture reader `internal/capture` (test infrastructure, tested
  at 97 %).
- Capture tests download nothing. They read committed files only,
  but for `TestExcerptsMatchSources`.
- **Tests survive a stall of the process.** A loaded CI runner can stop it for half a second. A test that only needs its I/O connection gives it a timeout of seconds (`owner`, `exclusiveOwner`, `fwdOpen`); one that waits for the timeout sets a short one. A test that asserts that something stays within a time (no timeout, a bounded Close) runs in `testenv.Undisturbed` and reports only that assertion to a `Timed`, opened where the time starts and ended where it ends. It is repeated, at most five attempts, only if the process stood still in that time; a stall is no proof of the cause, so such a failure never counts as a success. Every other failure is final, stall or not: ordinary assertions, those in Cleanup, and an attempt that ends early (`runtime.Goexit`). After a change to such a test, break the library and see that it still fails.

- **A file format that was released stays readable.** The files in
  `logixsnapshot/testdata/v1` are version 1 of the snapshot format, written by
  hand. `TestVersion1IsReadForever` has their checksums, reads them, and
  writes them again octet for octet. They are never changed or taken away; a
  test that fails on them asks for a new version of the format, and new files
  are added beside them.

## Interop pins

`interop/harness_test.go` pins the reference images of one
ethernetip-interop release by digest (`interopRelease`, `pinned`). Move the
pins only when that release changes what the suite tests against: an
adapter, an upstream pin, a case, a fixture or the contract. A harness
release that changes none of these (for example one that only records a
run of the `ethernetip-interop-otfabric` image) rebuilds the same images
under new digests; re-pinning to it changes no result and needs a release
of this library, which in turn leads to another own-image build and
another harness release. Skip such releases; the first paragraph of the
harness release notes says whether the reference images changed.

## Failures on main

A test that fails on `main`, in a merge commit's run or in a scheduled
run, is a finding (TEST-R01), not noise:

- It is recorded in an issue. For the scheduled runs (`fuzz.yml`,
  `interop.yml`) `scheduled-failure.yml` does that: a run that does not
  succeed opens an issue titled "Scheduled <workflow> failed on main" with
  the label `bug`, or comments on the one still open.
- A rerun may unblock work, but "it passed on rerun" is not a cause. The
  issue stays open until the failure has been reproduced (repeated under
  CPU contention if it is rare: `make stress`, `-count=N`, `-cpu=1,2,8`)
  and the code or the test fixed.
- A failing fuzz input is committed under `testdata/fuzz/` with the fix
  (the job uploads it as an artifact).

Past failures: the nightly `Fuzz (long)` run failed from 2026-11-15 to
2026-11-29, for a harness defect of the 32-bit job and a fuzz job that
outgrew its timeout ([#66](https://github.com/otfabric/go-ethernetip/issues/66),
[#67](https://github.com/otfabric/go-ethernetip/issues/67), both fixed).

## Platforms

CI runs the unit, e2e, chaos and stress suites natively on Linux amd64 and
arm64, macOS amd64 and arm64, and Windows amd64 and arm64 (job
"platforms"; with the race detector everywhere but Windows arm64, which
Go's race detector does not support), and cross-compiles for FreeBSD and 32-bit ARM Linux (`make
cross`; built, not tested). Nightly, `fuzz.yml` runs the tests of every
package with `GOARCH=386` (a 32-bit `int`) on Linux amd64. Multicast membership uses `IP_ADD_MEMBERSHIP`
on Unix and Windows; on other systems it reports `ErrUnsupported`. The
interop suite needs Docker and runs on Linux amd64 and arm64.

## Lifecycle contracts

The long-lived types against the rows of the contract matrix (L1–L16 of
the OT Fabric testing standard): `client.Client` (C), `client.Conn` (Cn),
`server.Server` (S), `scanner.Scanner` (Sc), `scanner.IO` (IO),
`implicit.Endpoint` (E), `implicit.Connection` (IC).

| Row | Covered by | Not covered |
|---|---|---|
| L1 Close twice | all types, `Close` and `Shutdown` in both orders, e2e `TestCloseIsRepeatable`; C `TestLifecycleAgainstServer`; Cn `TestConnAgainstServer`; S `TestLifecycle`; Sc `TestOptions`; IO `TestExchangeAndAPI`; E `TestEndpointClose`; IC `TestCloseStopsCallbacks` | — |
| L2 Two goroutines call Close | all types, mixed with `Shutdown`, e2e `TestCloseIsConcurrent`; C, Cn `client/lifecycle_test.go` `TestConcurrentClose`; S `server/lifecycle_test.go` `TestConcurrentClose`; Sc, IO `scanner/lifecycle_test.go` `TestConcurrentClose`; E, IC `implicit/lifecycle_test.go` `TestConcurrentClose`. That a later Close waits for the first, held inside application code, to return (`testenv.LaterCloseWaits`): S `TestLaterCloseWaitsForFirst`; C `TestClientLaterCloseWaitsForFirst` (and `Done`, `Err`), `TestLaterCloseBoundedByItsContext`; Cn `TestConnLaterCloseWaitsForFirst`; E `TestEndpointLaterCloseWaitsForFirst`; IC `TestConnectionLaterCloseWaitsForFirst`; Sc `TestScannerLaterCloseWaitsForFirst`; IO `TestIOLaterCloseWaitsForFirst` | — |
| L3 Close during a blocked read | C `TestClientCloseDuringRead`; Cn `TestConnCloseDuringRead`; S `TestHostileCloseWithIdlePeers`, `TestCloseUnregistered`; E `TestEndpointClose` | — |
| L4 Close during a write | C `TestClientCloseDuringWrite` (`Close` waits for the write, at most the client's timeout); Cn `TestConnCloseDuringWrite`, `TestConnWriteFailureBoundedByContext`; write failures: C `TestWriteFailure`, `TestSessionLostOnWriteFailure`, `TestWriteDeadlineIsClientTimeout`; S `TestReplyWriteFailure`, `TestCloseDuringReplyWrite`, `TestPeerThatStopsReading` (a peer that reads no reply loses its session at the write deadline) | — |
| L5 Close during the handshake | C `TestCloseWhileConnecting`, `TestCloseDuringConnect` (the attempt fails with `ErrClosed`; the state handler sees `StateConnecting`, then `StateDisconnected`), `TestStateOrderAtImmediateLoss` (a session lost at once is reported after `StateConnected`); Sc `TestOpenRacingClose` (`Open` waiting for the Forward_Open reply); S `TestStalledTLSHandshake` (its deadline, and `Close` before it), `TestCloseDuringRegisterSession` | — |
| L6 Cancel a pending request | C `TestTimeoutAndCancel`; Cn `TestConnAgainstServer`; e2e `TestStressCancellation` | — |
| L7 Response after the timeout | C `TestDroppedPackets`, `TestLateAndDuplicateReplies`; Cn `TestConnDroppedReplies`; e2e `TestStressCancellation`; S `TestClass3LateReply` (a handler returning after its Class 3 connection timed out sends no reply on it), `TestClass3OpenAfterDisconnect` (a Class 3 Forward_Open allowed before its session ended and committed after it opens nothing) | late replies are dropped with a Debug log and counted (`Client.Drops`, `Unmatched`) |
| L8 Response after a reconnect | C `TestLateReplyOfTheSessionBefore` (the next session has the same handle; before and after the answer of the request that waits), Cn `TestLateReplyOfTheConnectionBefore` (with the sequence count that the new connection waits for), IO `TestLateInputOfTheConnectionBefore` (a datagram of the connection that timed out is no input of the one opened after it) | S: not applicable, the originator opens again |
| L9 A callback calls a public method | S `TestHandlerCallsServer`; Sc, IO `TestCallbacksCallMethods` (`OnInput`, `OnState`); E, IC `TestCallbacksCallConnection` (`OnData`, `OnTimeout`); C `TestOnPacketSentSendsRequest` (a request from `Metrics.OnPacketSent`); S `TestListenerCallsServer` (an application listener's `Close` and `Addr` call the server); `logix.TagServer` `TestTagServerCheckReadCallsTagServer` (`Set`, `Get` and `AddTag` from `CheckRead`); C `TestStateHandlerCallsConnect` (`Connect` from the state handler at every state), `TestStateHandlerRequestAtConnected` (a request from it at `StateConnected`) | — |
| L10 A callback calls Close | all types with callbacks, `Close` and `Shutdown`, e2e `TestCloseFromACallback`; IO `TestOnStateCallsClose` (`IO.Close` and `Scanner.Close` from `OnState`, with and without `Reconnect`); IC `TestCallbacksCallConnection` (`Connection.Close` from `OnData` and `OnTimeout`); E, IC `TestCloseFromOnData` (`Connection.Close` and `Endpoint.Close` from `OnData`); IO `TestReopenOnStateCallsClose` (`IO.Close` and `Scanner.Close` from `OnState` on the reopening goroutine); Sc `TestOnInputCallsScannerClose` (`Scanner.Close`, with the scanner's own endpoint, from `OnInput`); S `TestHandlerCallsClose` (`Server.Close` from the handler of an unconnected and of a Class 3 request); C `TestOnPacketSentCallsClose` (`Client.Close` from `Metrics.OnPacketSent`); S `TestUDPCallbackCallsClose` (`Server.Close` from the Authorizer's UDP discovery decision and from the security events of the UDP socket); E `TestDropHookCallsClose` (`Endpoint.Close` from `IOMetrics.OnIODropped`); E, IC `TestOnTimeoutCallsClose` (`Endpoint.Close` and `Connection.Close` from `OnTimeout`), C `TestReaderHookCallsClose` (`Client.Close` from `OnPacketReceived`), `TestDecodeErrorHookCallsClose` (`Client.Close` from `OnDecodeError`), `TestLossHandlerCallsClose` (`Client.Close` from the state handler that reports a lost session). That such a `Close` still waits for the other goroutines, and that a `Close` on another goroutine waits for a callback in progress while its bound (`WithCloseTimeout`) is not over (it returns only once the callback returned, no goroutine is left and nothing is abandoned): C `TestCloseWaitsForLossReport` (the state handler that reports a lost session); IO `TestCloseWaitsForReopenOnState` (`OnState` on the reopening goroutine); S `TestCloseWaitsForHandler` (an unconnected and a Class 3 request, and `Server.Close` from a handler for the handler of another session). That past the bound `Close` and `Shutdown` return while a callback blocks, which is counted (`Abandoned`) and the only goroutine left, whose result is not used, and after which no goroutine is left (C11, C7): S `TestCloseAbandonsHandler`, `TestCloseAbandonsListenerAccept` (the `Accept` of the application's listener; the connection it returns afterwards is closed, not served), `TestCloseAbandonsTLSHandshake` (a TLS callback of the handshake; the connection is not served); E, IC `TestCloseAbandonsCallback`; Sc, IO `TestCloseAbandonsReopen` (a reopen attempt held by a hook of the client's; what it opens afterwards is closed again), `TestCloseLeavesADialerToTheClient` (one held by its `Dialer`, which the client counts); Sc `TestCloseAbandonsOwnEndpointCallback` (application code on the scanner's own endpoint); Sc `TestShutdownAbandonsReopenOnState` (`OnState` on the reopening goroutine; nothing reported after it); C `TestShutdownAbandonsLossReport` (the state handler that reports a lost session; `OnDisconnect` is not called after it); S `TestShutdownBoundedByCloseReports` (the report of a connection Shutdown ends). That `Server.Close` waits within its bound for a report of `LimitTCPConnections` or `LimitTCPConnectionsPerSource` in progress, and past it counts it (`Abandoned`), the only goroutine left until it returns, after which nothing more is reported (C11): S `TestTCPLimitReportAbandonedAtClose`. That `Server.Close` waits within its bound for a UDP discovery decision in progress, and past it counts it (`Abandoned`, `AbandonedRunning`), the only goroutine left until it returns, whose late allow answers nothing (C7, C11): S `TestUDPDecisionAbandonedAtClose`. That `Endpoint.Close` waits within its bound for an `OnIODropped` call in progress, and past it counts it (`Abandoned`), the only goroutine left until it returns (C11): E `TestCloseAbandonsDropHook`. That `Client.Close` waits for an `OnDecodeError` or `OnPacketReceived` call in progress within its bound, and past it counts it, the only goroutine left until it returns, after which nothing is reported (C11): C `TestCloseWaitsForDropReport`, `TestShutdownAbandonsDropReport`, `TestShutdownAbandonsPacketReport`. That `Endpoint.Close` and `Connection.Close` wait for an `OnTimeout` call in progress on a connection that timed out, so that none runs after they returned: E, IC `TestCloseWaitsForOnTimeout`. That `Server.Close` waits within its bound for the report of a Class 3 timeout in progress, and past it counts it (`Abandoned`, `AbandonedRunning`), the only goroutine left until it returns (C11): S `TestClass3TimeoutReportAtClose`. That a `Close` waits within its bound for an I/O `OnWrite`, an `OnInput` or an `OnData` in progress on another goroutine, and past it counts it (`Abandoned`, `AbandonedRunning`); called from it, it does not wait for itself; nothing is delivered after (C11): S `TestCloseAbandonsIOOnWrite`; Sc `TestScannerCloseAbandonsOnInput`; IC `TestCloseWaitsForOnDataWithinBound`, `TestCloseFromOnData`; C `TestBlockedPacketHookKeepsReplies` (`OnPacketReceived`); `internal/latest` `TestCloseAbandons`, `TestCloseFromDeliver` | `IO.Close` and `Scanner.Close` do not wait for an `OnState` call in progress on an application goroutine (the caller of `Open` or `Close`; `IOConfig.OnState`) |
| L11 Slow callback | documented: callbacks must not block (API.md); C `TestConnectWaitersBounded` (a `Dialer` that ignores its context holds only its own attempt: another `Connect` and a request reconnecting with `WithAutoReconnect` return within their context), `TestConnectWaiterGetsFailure`; C `TestOnPacketSentBlocks` (another request of the session and `Close` complete while `OnPacketSent` blocks); `logix.TagServer` `TestTagServerCheckReadBlocks` (`Set`, a write and a read of another session complete while `CheckRead` blocks); S `TestUDPDecisionBlocks` (another peer's UDP discovery is answered while the Authorizer blocks on one), `TestUDPEventsBounded` (discovery is answered while the security events block), `TestUDPEventsExit` (events that end their goroutine are followed by a new one); E `TestDropHookBlocks` (an established connection receives its data for ten of its timeouts while `OnIODropped` blocks, and the drops meanwhile are coalesced); C `TestDecodeErrorHookBlocks` (requests past malformed and foreign packets are answered while `OnDecodeError` blocks; the drops are counted, `Client.Drops`, and their reports coalesced); Sc `TestBlockedOnWriteTimesOutNothing` (a blocked I/O `OnWrite` at the target times out neither its connection nor another one, and the outputs it misses are counted); S `TestIOWriteDoesNotWaitForOnWrite`, Sc `TestInputDoesNotWaitForOnInput`, `internal/latest` `TestSupersede` (data is stored at once and the latest is delivered next) | otherwise no test. `implicit.Config.OnData` runs on a goroutine of its connection, never on the endpoint's receiving goroutine: a slow `OnData` delays neither reception nor timeouts, and data a newer datagram replaced is counted (`missed`, `Stats.Overwritten`); the connection's production and the library's own consume hook (`internal/iohook`) run on the cyclic goroutines |
| L12 Queue at capacity | C `TestMaxPendingCorrelation`; S `TestDelayedDiscoveryBound`, `TestTCPConnectionLimit`, `TestForwardOpenLimits`, `TestMaxConnectionsPerOriginator`, `TestMaxConnectionsPerOriginatorDefault` (one originator's default share, an eighth, and another originator beside it), `TestConcurrentRegisterLimit`, `TestConcurrentForwardOpenLimit`, `TestTCPShareIPv4`, `TestTCPShareIPv6`, `TestTCPShareWithoutIP`, `TestTCPShareFromAccept` (one source holds its share of the TCP connections from accept, with a decision of the Authorizer pending, a connection that sent nothing and a registered session; its next connection is closed before the Authorizer is asked, another source is served; an IPv6 /64 is one source, the connections without an IP address share one), `TestSessionShare`, `TestSessionShareOption`, `TestRegisterSessionAfterDisconnect` (a connection ended while its RegisterSession is decided registers none and holds no place), `TestConnectionShareIPv6`, `TestConnectionShareWithoutIP`, `TestSourceShares`, `TestSourceShareOptions` (each share strictly below its total above 1), `TestTCPLimitReportBounded` (connections refused while a report of `LimitTCPConnections` or `LimitTCPConnectionsPerSource` runs are closed at once and counted into the next, `SecurityEvent.Count`), `TestUDPDecisionBudget` (eight senders fill the UDP discovery decisions in progress, a ninth is refused at `LimitDiscoveryDecisions`), `TestUDPSenderShare` (one sender with stalled decisions holds at most its share, `LimitDiscoveryDecisionsPerSender`), `TestUDPSenderShareLeavesOthers`, `TestUDPSenderShareIPv6Prefix` (an IPv6 /64 is one sender, an IPv4-mapped address its IPv4 address), `TestUDPEventsBounded` (security events of the UDP socket waiting, `Server.DroppedEvents`); E `TestDropHookBlocks` (drop reports waiting: one per reason, `DropReportsCoalesced`), `TestDropAllocations` (a drop allocates nothing more with `IOMetrics` than without); e2e `TestStressSessionLimit`; S `TestHostAtItsShares` (one host at every share of its own, another host beside it), `TestSessionsOfAllHosts`, and the sizes and counts of `server/limits_test.go` at the limit and one over | — |
| L13 Concurrent sessions | S `TestHostileForeignSessionHandle`, `TestForwardCloseOtherOriginator`, `TestConcurrentOwners`; e2e `TestStressSharedSession`, `TestStressManyClients` | — |
| L14 Failure during construction | C `TestDialFailures`, `TestHostileRegisterReplies`; S `TestListenErrors`, `TestIOEndpointFailure`, `TestTLSHandshakeFailureReleasesSlot`, `TestNothingKeptAfterTheEnd` (a connection of each kind leaves no entry after each way to end, a failed open included); E, IC `TestOpenErrors`, `TestMulticastJoinFailure`, `TestEndpointClose`; Sc `TestOpenWithoutTarget`, `TestReplyAPIs`, `TestForwardOpenReplyConnectionID`; the leak checks of each package | — |
| L15 Shutdown(ctx) | S `TestCloseAbandonsHandler` (`Server.Shutdown`); E `TestCloseAbandonsCallback` (`Endpoint.Shutdown`); Sc `TestCloseAbandonsReopen`, `TestShutdownAbandonsReopenOnState` (`Scanner.Shutdown`); C `TestShutdownAbandonsLossReport` (`Client.Shutdown`); e2e `TestCloseIsBounded`, `TestCloseFromACallback` (all types but Cn, the same checks for each): each returns within its context, with an error that matches `ErrClosed` and the context's, and counts what it abandoned; `Close` is `Shutdown` bounded by `WithCloseTimeout` | Cn runs no application code, and abandons none: `TestConnCloseReportsTheTarget` checks its bound |
| L16 Close racing a reconnect | IO `TestCloseDuringReconnect`; Sc `TestOpenRacingClose`; C reconnects only inside a request (L5) | — |

Application code that does not return normally is stopped at each call
site of the library and logged at Error level with its stack; one test per
call site checks the entry and what the library does next:
`server/callbacks_test.go` (`TestHandlerDoesNotReturnNormally`: a
`ServiceFunc`, `Attribute.Get` and `Set`, an application `Object`'s
`ServeCIP`, a `SymbolHandler`, `Assembly.OnWrite` by Set_Attribute_Single,
each answered 0x10 with the session going on;
`TestResetHandlerDoesNotReturnNormally`,
`TestMultipleServiceHandlerDoesNotReturnNormally`,
`TestConfigurationOnWriteDoesNotReturnNormally`,
`TestIOOnWriteDoesNotReturnNormally`, `TestMetricsDoNotReturnNormally`:
every hook of `Metrics`, `ServerMetrics` and `IOMetrics`),
`logix/tagserver_test.go` (`TestTagServerOnWriteDoesNotReturnNormally`),
`implicit/callbacks_test.go` (`Produce`, `OnData`, `OnTimeout`, the
`IOMetrics` hooks), `scanner/callbacks_test.go` (`OnInput`, `OnState`),
`client/callbacks_test.go` (the state handler, every hook of `Metrics` and
`RequestMetrics`) and `internal/callback` itself. The logger is
application code too: `internal/logx` `TestLoggerPanics` (every entry path
of a logger that panics drops the entry and counts it) and
`server/appcode_test.go` `TestLoggerPanicsServer` (with such a logger the
server answers, survives a handler that panics, and closes).

## Callback regression evidence (C1–C12)

The rows of the OT Fabric concurrency standard (engineering policy 1.8,
"Callback regression evidence") per type that calls application code.
Letters as above; `logix.TagServer` (TS) runs inside a server.

### Server (S, TS)

| Row | Covered by |
|---|---|
| C1 blocks | S `TestUDPDecisionBlocks`, `TestUDPRefusalsLoggedOffSocket` (the logger blocks on the refusals' entry), `TestIOWriteDoesNotWaitForOnWrite`, `TestClass3TimeoutReportsBounded`, `TestIOTimeoutReportsBounded`, `TestOrphanReportsBounded` (the reports of connections that end on a timer or watchdog block), `TestBlockedOnIOSentKeepsProduction` (`OnIOSent` blocks on a multicast production), `TestBlockingHandlerHoldsItsSession` (a blocking request handler holds only its own session); TS `TestTagServerCheckReadBlocks`; the logger: S `TestCloseBoundedWhileLoggerBlocks` (Close within its bound while the logger blocks on a session's or Serve's entry), `TestLoggerDelaysNoSession` (entries are written on the logging goroutine); application-supplied code: S `TestApplicationConnectionBounded` (an application listener's `Accept`, `Close`, and a connection's `RemoteAddr`, `Read`, `Write`, `Close` that ignore the bound), `TestApplicationConnectionServed` |
| C2 re-enters | S `TestHandlerCallsServer`, `TestListenerCallsServer`; TS `TestTagServerCheckReadCallsTagServer` |
| C3 other API | TS `TestTagServerCheckReadCallsTagServer` (`Get`, `Set`, `AddTag` from `CheckRead`); S `TestHandlerCallsServer` |
| C4 calls Close | S `TestHandlerCallsClose`, `TestUDPCallbackCallsClose`, `TestCloseAbandonsIOOnWrite`, `TestReportConsumerCallsClose` (`Close` and `Shutdown(context.Background())` from a consumer of the report lane do not wait for themselves) |
| C5 reservations full | S `TestUDPDecisionBudget`, `TestUDPSenderShare`, `TestUDPSenderShareLeavesOthers`, `TestUDPSenderShareIPv6Prefix`, `TestUDPRefusalsLoggedOffSocket`, `TestUDPEventsBounded`, `TestTCPLimitReportBounded`, `TestIOWriteDoesNotWaitForOnWrite`, `TestTimeoutReportsOverflow` (64 connection-end security events wait, the rest are counted, `DroppedEvents`), `TestSecurityEventsNotHeldByMetrics`, `TestSecurityEventsNotHeldByServerMetrics` (a blocked `Metrics.OnDisconnect` or `ServerMetrics.OnConnectionClosed` fills the report lane, the rest counted in `DroppedReports`, while every connection's security event is reported, in order, and none is dropped) |
| C6 repeated timeouts | e2e `TestStressReconnectStorm`, `TestStressConnectCycles`, `TestStressShutdownUnderLoad`, with the leak check of each package |
| C7 late result | S `TestClass3LateReply`, `TestClass3OpenAfterDisconnect`, `TestUDPDecisionAbandonedAtClose`, `TestCloseAbandonsHandler`, `TestCloseAbandonsListenerAccept`, `TestCloseAbandonsTLSHandshake`; TS `TestTagServerCheckReadLateAllow`; S `TestTLSConfigForClientWithRandFailsHandshake` (a configuration from `GetConfigForClient` with a `Rand` fails the handshake) |
| C8 observer blocks | S `TestUDPEventsBounded` (UDP discovery is answered while `SecurityEvents` blocks); `TestClass3TimeoutReportsBounded`, `TestIOTimeoutReportsBounded`, `TestShutdownBoundedByCloseReports` (the reports of connections that time out or that Shutdown ends run on the server's report goroutine); the other TCP security events and `ServerMetrics` run on the session goroutine of the peer that caused them, documented "must return at once"; `TestConnectionEndReportsBounded` (the reports of the end of TCP connections hold one goroutine, not one per connection) |
| C9 store | n/a: no store or persistence callback; a configuration `OnWrite` is answered within its Forward_Open, not committed to storage |
| C10 panic, Goexit | S `TestHandlerDoesNotReturnNormally` and the other `...DoesNotReturnNormally` tests of `server/callbacks_test.go`, `TestCallbackExitsServer` and the other `TestCallbackExits...` tests, `TestUDPDecisionExits`, `TestUDPEventsExit`, `TestLoggerPanicsServer`; `internal/callback` `TestValue` (a panic value is logged by its type, without calling its methods); TS `TestTagServerOnWriteDoesNotReturnNormally`; S `TestApplicationConnectionPanics` (an application connection's `Read` or `Write` panics: that connection ends, logged) |
| C11 abandoned at shutdown | S `TestCloseAbandonsHandler`, `TestCloseAbandonsListenerAccept`, `TestCloseAbandonsTLSHandshake`, `TestCloseWaitsForHandler` (within the bound), `TestCloseAbandonsIOOnWrite`, `TestTCPLimitReportAbandonedAtClose`, `TestUDPDecisionAbandonedAtClose`, `TestClass3TimeoutReportAtClose`, `TestShutdownBoundedByCloseReports`, `TestTimeoutReportsOverflow`; counted in `Abandoned` and `AbandonedRunning`: S `TestShutdownCountsWhatItAbandons` (a report, an I/O `OnWrite`, a UDP security event), `TestShutdownWithoutDeadlineIsBounded` (`Shutdown(context.Background())` bounded by `WithCloseTimeout`), `TestCloseRunsNoApplicationCodeOnItsCaller` (nothing logged on the caller past the bound); S `TestApplicationConnectionBounded` (counted in `Abandoned`, and `AbandonedRunning` falls to 0 once the methods return; a connection `Close` due after `Shutdown` is counted at once); drained within the bound or counted: S `TestShutdownAccountsForUDPEvents`, `TestEventsAfterCloseCounted`, `TestShutdownEventLaneFromConsumer` (queued UDP security events, `DroppedEvents`), `TestShutdownAccountsForPendingOnWrite` (a waiting `OnWrite` value, `Assembly.Discarded`); not counted: S `TestIOTimeoutIsNotAbandoned` (an I/O connection timeout abandons nothing); no application code after the handshake: S `TestTLSApplicationRandNotUsedAfterHandshake`, `TestWithTLSRefusesRand` (`tls.Config.Rand` is refused, so crypto/tls reads crypto/rand for a reply and for the close_notify on `Shutdown`'s caller), `TestTLSConfigChangedAfterOptionNotUsed`, `TestTLSConfigForClientChangedAfterHandshakeNotUsed` (a Rand set on the configuration after `WithTLS`, or on `GetConfigForClient`'s after the handshake, is not used), `TestTLSConfigForClientErrorPassedOn` |
| C12 nothing configured | S `TestUnsetExplicitPathAllocations`, `TestIOWriteAllocations` |

### I/O endpoint and connection (E, IC)

| Row | Covered by |
|---|---|
| C1 blocks | E `TestDropHookBlocks`, `TestIOReceivedHookBlocks`, `TestIOSentHookBlocks`, `TestReceiveErrorsLoggedOffReceiver`, `TestSendFailureLoggerBlocks` (the logger blocks); IC `TestBlockedOnDataKeepsConnections`. The server's and the scanner's own consumer and producer (`internal/iohook`) copy on the cyclic goroutines and run no application code |
| C2, C3 | E, IC `TestCallbacksCallConnection` |
| C4 calls Close | E, IC `TestCloseFromOnData`, `TestOnTimeoutCallsClose`, `TestCallbacksCallConnection`; E `TestDropHookCallsClose`, `TestIOHookCallsClose`; IC `TestOnTimeoutCallsShutdown` |
| C5 reservations full | E `TestDropHookBlocks` (one waiting report per reason, `DropReportsCoalesced`), `TestIOReportsBounded` (1024 waiting reports, `IOReportsDropped`), `TestReceiveErrorsLoggedOffReceiver` (one entry for the errors since the previous one); IC `TestBlockedOnDataKeepsConnections` (the mailbox: the latest data, `missed`, `Stats.Overwritten`) |
| C6 repeated timeouts | e2e `TestIOTimeoutAndRecovery`, `TestStressConnections` |
| C7 late result | IC `TestCloseFromOnData`, `TestCloseWaitsForOnDataWithinBound` (a value that waits at Close is delivered within the bound, counted in `Stats.Discarded` past it; nothing after), `TestSetProduced` (`ErrClosed` after Close); IC `TestNothingDeliveredAfterClose`; E `TestNoIOReportAfterClose`, `TestNoDropReportAfterClose`, `TestNoFaultEntryAfterClose` (nothing reported after `Endpoint.Close`, the rest counted) |
| C8 observer blocks | IC `TestOnTimeoutExits`, `TestOnTimeoutDoesNotReturnNormally` (the connection ends in any case) |
| C9 store | n/a: no store |
| C10 panic, Goexit | E, IC `TestOnDataDoesNotReturnNormally`, `TestOnTimeoutDoesNotReturnNormally`, `TestIOMetricsDoNotReturnNormally`, `TestOnDataExits`, `TestOnTimeoutExits`, `TestIOMetricsExit`; E, IC `TestFailureLogDoesNotDelayDelivery` (the failure is logged on a logging goroutine) |
| C11 abandoned at shutdown | E, IC `TestCloseAbandonsCallback`, `TestCloseWaitsForOnTimeout` (within the bound), `TestCloseWaitsForOnDataWithinBound`; E `TestCloseAbandonsDropHook`, `TestCloseAbandonsIOHook`; counted in `Abandoned` and `AbandonedRunning`: E `TestEndpointCloseCountsAbandonedLaneCall` (`OnData`, `OnIOReceived`), `TestEndpointShutdownWithoutDeadlineIsBounded`, `TestShutdownRunsNoApplicationCodeOnItsCaller`; IC `TestCloseCountsOnDataOfTimedOutConnection`, `TestConnectionShutdownBounded`; log entries dropped and counted: E `TestEndpointLogDropsCounted` (`EndpointStats.DroppedLogEntries`) |
| C12 nothing configured | E `TestUnsetImplicitPathAllocations` (the library's consumer and the `OnData` mailbox), `TestDropAllocations`, `TestIOReportAllocations`, `TestFaultReportAllocations` |

### Scanner (Sc, IO)

| Row | Covered by |
|---|---|
| C1 blocks | IO `TestInputDoesNotWaitForOnInput`; Sc `TestBlockedOnWriteTimesOutNothing`, `TestBlockedIOMetricsTimesOutNothing` |
| C2, C3 | Sc, IO `TestCallbacksCallMethods` (`OnInput`, `OnState`) |
| C4 calls Close | IO `TestOnStateCallsClose`, `TestReopenOnStateCallsClose`; Sc `TestOnInputCallsScannerClose`, `TestScannerCloseAbandonsOnInput`; IO `TestReopenOnStateCallsShutdown` |
| C5 reservations full | IO `TestInputDoesNotWaitForOnInput` (the latest input supersedes, `IO.Superseded`), `TestOnInputReportsMissed` (the next `OnInput` call reports the inputs superseded before it, `missed`, which add up to `IO.Superseded`) |
| C6 repeated timeouts | IO `TestReconnect`; e2e `TestIOTimeoutAndRecovery`, `TestScannerManyAdapters` |
| C7 late result | Sc, IO `TestCloseAbandonsReopen` (a connection an abandoned reopen attempt opens is closed again); IO `TestClosedIOReportsNothing`; IO `TestNothingDeliveredAfterIOClose`; Sc, IO `TestClosedReopenOpensNothing` (a reopen attempt opens nothing once Close began) |
| C8 observer blocks | IO `TestOnStateDoesNotReturnNormally`, `TestOnStateExitsAtOpen`, `TestOnStateExitsAtTimeout`, `TestOnStateExitsWhileReconnecting`, `TestOnStateExitsAtReconnected`; `TestCloseWaitsForReopenOnState`, `TestShutdownAbandonsReopenOnState` (`OnState` on the reopening goroutine is waited for within the bound, then counted) |
| C9 store | n/a: no store |
| C10 panic, Goexit | IO `TestOnInputExits`, `TestOnInputDoesNotReturnNormally`, the `TestOnStateExits...` tests, `TestReopenExitsWhileClosing`; IO `TestFailureLogDoesNotDelayOnInput` |
| C11 abandoned at shutdown | Sc, IO `TestCloseAbandonsReopen`; Sc `TestCloseAbandonsOwnEndpointCallback` (`OnTimeout` of a connection the application opened on the scanner's endpoint), `TestScannerCloseAbandonsOnInput`, `TestShutdownAbandonsReopenOnState`; IO `TestCloseWaitsForReopenOnState` (within the bound); counted in `Abandoned` and `AbandonedRunning`: Sc `TestScannerCloseCountsAbandonedOnInput`, `TestCloseCountsOnInputOfTimedOutConnection`, `TestSharedEndpointAbandonsCountInScanner` (a shared endpoint), `TestScannerShutdownWithoutDeadlineIsBounded`, `TestShutdownClosesConnectionsWithinOneBound` (one bound for N IOs), `TestShutdownRunsNoApplicationCodeOnItsCaller`; IO, Sc `TestScannerCloseBoundedWhileOnStateBlocks` (`OnState(StateDisconnected)` runs off the caller of `Close`); Sc, IO `TestCloseRunsNoClientHookOnItsCaller` (the Forward_Close, and so the client's request hooks, runs on a goroutine of the IO, counted past the bound), Sc `TestShutdownForwardClosesWithinOneBound` (the Forward_Closes of N IOs under one deadline); IO `TestCloseDeliversWaitingInput` (a waiting input is delivered within the bound, `IO.Discarded` past it); Sc `TestLogDropsCounted` (`Scanner.DroppedLogEntries`) |
| C12 nothing configured | IO `TestInputDoesNotWaitForOnInput` (an input allocates nothing) |

### Client (C, Cn)

| Row | Covered by |
|---|---|
| C1 blocks | C `TestConnectWaitersBounded` (a `Dialer` that ignores its context), `TestDecodeErrorHookBlocks`, `TestOnPacketSentBlocks`, `TestBlockedPacketHookKeepsReplies`; application-supplied code: C `TestDialerConnBounded`, `TestDialerConnWriteOverrun` (a `WithDialer` connection), `TestConnectBoundedWhileDialerIgnoresContext` (a `Dialer`, a connection's `Read`, a TLS callback), `TestSessionCachePutOffConnect` (a `ClientSessionCache`), `TestTLSRenegotiationRefused`, `TestTLSApplicationRandNotUsedAfterHandshake` (`tls.Config.Rand` is refused, so no application code runs on the reader or on `Close`'s caller after the handshake), `TestTLSConfigChangedAfterOptionNotUsed` (a Rand set on the configuration after `New` is not used); the write lock: C `TestWriteLockWithinRequestDeadline`, Cn `TestConnWriteLockWithinRequestDeadline` |
| C2 re-enters | C `TestStateHandlerCallsConnect`, `TestOnPacketSentSendsRequest` |
| C3 other API | C `TestStateHandlerRequestAtConnected`, `TestConnectWaitersBounded` |
| C4 calls Close | C `TestOnPacketSentCallsClose`, `TestReaderHookCallsClose`, `TestDecodeErrorHookCallsClose`, `TestLossHandlerCallsClose`, `TestDialerConnWriteCallsClose`, `TestCloseFromDialerConnReadNoSelfWait` (`Close` from a `WithDialer` connection's `Read` returns at once and counts the reader) |
| C5 reservations full | C `TestMaxPendingCorrelation` (`WithMaxPending` turns), `TestDecodeErrorHookBlocks` (one waiting report per reason, `DropStats.ReportsCoalesced`), `TestPacketReportsBounded` (1024 waiting reports, `DropStats.ReportsDropped`), `TestAbandonedDialsBounded` (one abandoned dial at a time; later attempts fail with `ErrBusy`), `TestReadersBoundedAcrossReconnects` (one session reader left inside a `WithDialer` connection's `Read`) |
| C6 repeated timeouts | e2e `TestStressReconnectStorm`, `TestStressConnectCycles`, `TestStressCancellation`; C `TestAbandonedDialsBounded`, `TestReadersBoundedAcrossReconnects` (`Abandoned`, and `AbandonedRunning` falling back once the code returns), `TestReconnectWaitsForReaderWithinContext` |
| C7 late result | C `TestDroppedPackets`; Cn `TestConnDroppedReplies` (late replies are dropped and counted, `DropStats.Unmatched`) |
| C8 observer blocks | C `TestStateOrderAtImmediateLoss`, `TestCloseDuringConnect`, `TestStateHandlerDoesNotReturnNormally`, `TestStateChangesOffRequestGoroutine`, `TestWriteFailureReportedOffCaller` (state changes are reported on the client's goroutine), `TestDisconnectFollowsLossReport` (a loss while the state handler still reports an earlier change: `OnDisconnect` waits for the report of the loss) |
| C9 store | n/a: no store |
| C10 panic, Goexit | C `TestStateHandlerDoesNotReturnNormally`, `TestMetricsDoNotReturnNormally`, `TestReaderHookExits`, `TestDecodeErrorHookExits`, `TestStateHandlerExitsAtConnect`, `TestStateHandlerExitsAtLoss`, `TestConnectHookExits`, `TestRequestHooksExit`, `TestDisconnectHookExits` |
| C11 abandoned at shutdown | C `TestShutdownAbandonsDropReport`, `TestShutdownAbandonsPacketReport`, `TestShutdownAbandonsLossReport` (counted past the bound, nothing reported after), `TestNoReportAfterClose` (no report starts after Close), `TestCloseWaitsForDropReport`, `TestCloseWaitsForLossReport` (within the bound), `TestBlockedPacketHookKeepsReplies` (`Close` returns while `OnPacketReceived` blocks); C `TestShutdownWithoutDeadlineIsBounded`, `TestCloseRunsNoApplicationCodeOnItsCaller` (`OnPacketSent` of Close's UnRegisterSession and the logger), `TestAbandonedRunningFalls` |
| C12 nothing configured | C `TestPacketReportAllocations` (a packet read allocates nothing for its report). Not covered: no allocation test of the client's request path |

## Benchmarks

Measured on 2026-12-11 at commit 682da56 (with the benchmarks' `b.Loop`
form), on an Apple M1 (darwin/arm64), Go 1.27.5, loopback, on an otherwise
idle machine: `make bench`, which runs

```sh
go test -count=6 -run='^$' -bench=. -benchmem ./cip ./encap ./implicit ./e2e > bench.txt
go run golang.org/x/perf/cmd/benchstat@v0.0.0-20261209194708-331cfee220ce bench.txt
```

Each figure is benchstat's median of six runs, ± its 95% confidence
interval. These are observed figures for this machine, not guarantees.

| Benchmark | Time per operation | Allocations |
|---|---|---|
| EPATH encode (6 segments), `BenchmarkPathEncode` | 31.0 ns ± 17% | 0 |
| EPATH decode, `BenchmarkPathDecode` | 183 ns ± 7% | 9 (312 B) |
| Request encode / decode, `BenchmarkRequestEncode` / `Decode` | 18.5 ns ± 3% / 77.3 ns ± 1% | 0 / 4 (112 B) |
| Response decode, `BenchmarkResponseDecode` | 13.3 ns ± 1% | 0 |
| Forward_Open encode + decode, `BenchmarkForwardOpenRoundTrip` | 187 ns ± 6% | 7 (200 B) |
| Multiple Service Packet of 16 requests, encode + split, `BenchmarkMultipleService` | 736 ns ± 1% | 20 |
| Encapsulation packet encode (500 octets), `BenchmarkPacketEncode/500B` | 16.4 ns ± 10% | 0 |
| `ReadPacket` (500 octets), `BenchmarkReadPacket/500B` | 30.0 ns ± 26% | 0 |
| SendRRData decode, `BenchmarkDecodeRRData` | 19.7 ns ± 1% | 1 (64 B) |
| I/O datagram encode / decode, `BenchmarkMessageEncode` / `Decode` | 49.9 ns ± 19% / 24.6 ns ± 19% | 3 / 1 |
| I/O receive path (decode, checks, delivery), `BenchmarkConsume` | 95.0 ns ± 10% | 1 (64 B) |
| Explicit request round trip (unconnected), `BenchmarkExplicitLatency` | 32.8 µs ± 14% | 30 |
| Explicit request round trip (Class 3), `BenchmarkConnectedLatency` | 33.7 µs ± 9% | 30 |
| Shared session, 8 × GOMAXPROCS goroutines, `BenchmarkSharedSessionThroughput` | 9.5 µs ± 1% per request | 28 |
| One session per goroutine, `BenchmarkConcurrentClients` | 13.9 µs ± 11% per request | 28 |
| Multiple Service Packet of 16 requests, round trip, `BenchmarkMultipleService16` | 41.9 µs ± 50% | 171 |
| Logix read of 1000 INT (Class 3), `BenchmarkLogixReadArray` | 35.6 µs ± 13% | 35 |

A wide interval (the Multiple Service Packet of 16 requests) is a noisy
measurement: rerun it before drawing a conclusion from it. To compare two
versions, run `make bench` on each on the same machine and pass both files
to the same benchstat.

An earlier comparison, kept as evidence for the v0.8.0 change it measured:
on an Apple M1, Go 1.27.4, on 2026-11-14, `go test -run '^$' -bench
'BenchmarkConsume$' -benchtime 2s ./implicit`, fifteen runs of v0.8.0
interleaved with fifteen of v0.7.1's code on a loaded machine (load average
15 to 21) gave 138–417 ns for v0.8.0 and 139–465 ns for v0.7.1 (109–153 ns
on an idle machine): the stop of a callback that does not return normally
added no measurable cost. Every datagram of the benchmark is newer than the
last and reaches the callback (`TestConsumeDatagram`).

Numbers depend on the machine; compare runs on the same one. No
comparison with the reference implementations is published: they run in
containers through the interop harness, whose start-up dominates any
measurement.

## When CI runs

| Event | Workflow | What runs |
|---|---|---|
| Pull request | `pr.yml` | `docs.yml` (docsync, otfabric-policy) always; `ci.yml`, `interop.yml` unless every changed file is documentation; then `OT Fabric Required Checks` |
| Push to a branch | none | nothing; dispatch `ci.yml`, `interop.yml` to test a branch without a pull request |
| Push to `main` | `docs.yml` | the light checks; the merged commit was tested as the pull request's merge commit |
| Schedule | `fuzz.yml`, `interop.yml` | the scheduled runs, on `main`; `scheduled-failure.yml` opens an issue for one that does not succeed |
| Release | `release.yml` | the release workflow tests the release commit again |

Documentation means an added or modified `*.md` file outside `.github/`, `testdata/` and `vendor/`, other than `AGENTS.md` and `CLAUDE.md`. A deleted or renamed document, or any other file, runs everything. `OT Fabric Required Checks` fails unless every job that applies succeeded; its summary lists them.
