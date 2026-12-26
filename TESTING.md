# Testing

How MicroMITMProxy is tested, what the tests found in version 1.0, what the proxy costs, and how to repeat the
figures in the readme. The runs on Windows were made by hand and cannot be repeated from this repository.

## The test stand

The tests treat the proxy as a black box. `TestMain` builds the binary; each test starts it as a child process, the
way a parent program would, reads its stdout, and talks to it over real sockets. Nothing calls into the proxy's code,
so the same tests ran against version 1.0, against version 2.0, and against another proxy.

- Certificates (a debugging authority, an origin authority, origin certificates) are made for each run. No key is
  stored in the repository.
- Origins are local servers written for the test: HTTP, HTTPS, WebSocket, raw TCP and raw TLS servers that can stall,
  cut off, send early, send late or never answer.
- Where the behaviour of the client library could be the cause, a test first runs the same exchange **without the
  proxy** and compares (four tests do). A test whose control run already fails is skipped with that reason, so no
  test blames the proxy for the behaviour of the client library.
- Memory, open descriptors and threads of the proxy are read from `/proc` while it runs (Linux).

Test names say what they are:

| Prefix | Meaning |
|---|---|
| `TestWorks_` | behaviour that has to hold |
| `TestFinding_` | written to prove a fault; passes when the fault is gone |
| `TestPin_` | records behaviour that is a decision and not a fault, and prints what it observed |

## Run it

```console
$ go test -count=1 .                  # 99 tests, about two minutes
$ E2E_RACE=1 go test -count=1 .       # the same with the proxy built with Go's race detector
$ E2E_SOAK=2m go test -count=1 -run 'TestFinding_LongRun|TestFinding_Plain_OriginSilentForEver' -timeout 15m .
$ E2E_PROXY_BINARY=/path/to/another/proxy go test -count=1 .     # the same tests against another program
```

The third line starts the two long runs, which the first line skips. `openssl` and `curl` are used by a few tests;
those are skipped when the programs are missing.

## Results

Measured on 26 December 2026: Linux, AMD Ryzen 9 7900, in the official Go container limited to 6 cores and 4 GiB.

| Run | Result |
|---|---|
| 2.0, Go 1.27.5 | 97 pass, 0 fail (115 s); the two long runs are started separately |
| 2.0, Go 1.27.5, race detector | 97 pass, 0 fail, 0 data races (147 s) |
| 2.0, Go 1.26.12 | 97 pass, 0 fail (116 s) |
| 2.0, long run of 2 minutes: mixed HTTP, HTTPS, WebSocket and failing connections, 1,818 rounds | pass; memory 13 → 13 MiB, open descriptors 11 → 7, 67,618 log lines |
| 2.0, second long run: an origin that never answers and a client that has left | pass; the connection to the origin is given up after two minutes (open descriptors 7 at rest, 9 during the request, 7 again) |
| 2.0, the same kind of load for 10 minutes, 8,282 rounds (run once, on an earlier build of the same day) | pass; memory 13 → 15 MiB (peak 16), open descriptors 10 → 6, 307,746 log lines |
| 1.0, 10 minutes, 8,269 rounds (run once on 25 December 2026, with the test as it was that day) | fail; memory 13 → 486 MiB, open descriptors 16 → 16,551 |
| 1.0, all tests | 41 pass, 56 fail; the long run fails (row above), the second long run was not made with 1.0 |

Single figures, each from the test named:

| Figure | Test |
|---|---|
| 64 MiB body, up or down: proxy memory +6 MiB | `TestFinding_LargeBodies_MemoryStaysBounded` |
| 128 MiB through one WebSocket: 21 MiB after the first 8 MiB, 19 MiB at the end (peak 29) | `TestWorks_Edge_WSS_MemoryStaysFlatOverManyMessages` |
| 80 requests of 1 MiB with nobody reading stdout: all answered, peak memory 152 MiB, 95 log lines dropped and reported | `TestWorks_ParentDoesNotRead_TrafficGoesOnAndTheLossIsReported` |
| The proxy ends within a second after its parent (it checks once a second; 0.5 s in this run) | `TestWorks_ParentPid_ProxyEndsWhenTheParentIsGone` |
| Start until it listens, memory at rest | `compare/mitmdump/start-time.sh`, five starts; see "Next to mitmproxy" |

## Every test, in version 1.0 and now

"1.0" is commit `8515f6d`, the last one before the rewrite, built from this repository's history and run behind
`E2E_PROXY_BINARY`. Nine of its 56 failures are no faults of 1.0, because the tests check something that came with
2.0: the four named `TestWorks_Authority_…` (1.0 came with a fixed authority), `TestWorks_Log_BodyLimitCutsTheLogOnly`,
`TestFinding_Log_BodyCutAfterUnpackingOrInsideACharacter` and `TestWorks_ParentPid_ProxyEndsWhenTheParentIsGone`
(new flags), `TestWorks_Log_InterimResponse` (a new log entry) and
`TestFinding_Log_RequestsWithoutResponsesDoNotPileUp` (a limit of the new log reader).

### `e2e_test.go`: the basics (start, certificate authority, HTTP, HTTPS, WebSocket, certificates, log entries)

| Test | 1.0 | 2.0 |
|---|---|---|
| `TestWorks_ReportsPortAndListensOnLoopbackOnly` | pass | pass |
| `TestWorks_PortFlag` | pass | pass |
| `TestPin_InvalidPortExitsWithCode1` | pass | pass |
| `TestWorks_Authority_CreatedWhenMissing` | **fail** | pass |
| `TestWorks_Authority_HalfPairRefused` | **fail** | pass |
| `TestWorks_Authority_PairThatCannotWorkIsRefused` | **fail** | pass |
| `TestWorks_Authority_KeyReadableByOthersIsReported` | **fail** | pass |
| `TestWorks_HTTP_GetAndPost` | pass | pass |
| `TestWorks_HTTP_LogEntries` | pass | pass |
| `TestPin_HTTP_OriginDown` | pass | pass |
| `TestWorks_HTTPS_GetAndPost` | pass | pass |
| `TestWorks_HTTPS_SeveralRequestsOnOneConnection` | pass | pass |
| `TestWorks_HTTPS_ParallelRequestsToANewHost` | pass | pass |
| `TestPin_HTTPS_NegotiatesHTTP11` | pass | pass |
| `TestPin_HTTPS_LeafCertificate` | pass | pass |
| `TestFinding_HTTPS_LeafIsMadeOncePerHost` | pass | pass |
| `TestFinding_HTTPS_LeafSubjectIsTheHost` | **fail** | pass |
| `TestFinding_HTTPS_HostGivenAsIPAddress` | **fail** | pass |
| `TestFinding_HTTPS_UpstreamCertificateIsVerified` | **fail** | pass |
| `TestFinding_CompressedBodyIsReadableInTheLog` | **fail** | pass |
| `TestFinding_StreamedResponseArrivesBeforeItEnds` | **fail** | pass |
| `TestWorks_WSS_Echo` | pass | pass |
| `TestFinding_WSS_WithCompression` | **fail** | pass |
| `TestFinding_WSS_ServerSpeaksFirst` | **fail** | pass |
| `TestFinding_WSS_FragmentedMessage` | pass | pass |
| `TestWorks_WSS_PingPongAndClose` | pass | pass |
| `TestFinding_WS_PlainThroughConnect` | **fail** | pass |
| `TestFinding_WS_PlainUpgradeRequestToTheProxy` | **fail** | pass |

### `e2e_robust_test.go`: long runs, kinds of connection, failures, "as if it was not there", edge cases, real clients

| Test | 1.0 | 2.0 |
|---|---|---|
| `TestFinding_HTTPS_UpstreamClosedIdleConnection` | **fail** | pass |
| `TestFinding_HTTPS_UnreachableOriginGivesAnHTTPError` | **fail** | pass |
| `TestWorks_OriginBreaksOffMidBody_ClientSeesAnError` | pass | pass |
| `TestFinding_OriginNeverAnswers_ClientGone_UpstreamIsReleased` | **fail** | pass |
| `TestWorks_Tunnel_SilentAtFirst_IsKeptAndStillWorks` | **fail** | pass |
| `TestPin_ParentDoesNotReadOutput` | pass | pass |
| `TestPin_ParentIsGone` | pass | pass |
| `TestFinding_Tunnel_TLSWithSomethingOtherThanHTTPInside` | **fail** | pass |
| `TestFinding_Tunnel_ContentThatIsNotTLS` | **fail** | pass |
| `TestPin_ClientDoesNotTrustTheProxy` | pass | pass |
| `TestWorks_HTTPS_LongPoll` | pass | pass |
| `TestFinding_LargeBodies_MemoryStaysBounded` | **fail** | pass |
| `TestFinding_WSS_OriginConnectionLost_ClientIsTold` | **fail** | pass |
| `TestFinding_WSS_ClientConnectionLost_OriginIsTold` | **fail** | pass |
| `TestWorks_WSS_CloseCodeFromOriginReachesClient` | pass | pass |
| `TestWorks_WSS_CloseCodeFromClientReachesOrigin` | pass | pass |
| `TestWorks_WSS_LargeBinaryMessage` | pass | pass |
| `TestWorks_WSS_PingFromOriginIsAnswered` | pass | pass |
| `TestWorks_WSS_ManyMessagesInBothDirectionsAtOnce` | pass | pass |
| `TestWorks_WSS_SubprotocolIsNegotiated` | pass | pass |
| `TestWorks_WSS_RefusedUpgradeReachesClientAsStatus` | pass | pass |
| `TestFinding_Invisible_RequestReachesOriginUnchanged` | **fail** | pass |
| `TestFinding_Invisible_ResponseReachesClientUnchanged` | **fail** | pass |
| `TestFinding_Invisible_Expect100Continue` | **fail** | pass |
| `TestFinding_Invisible_InterimResponse` | **fail** | pass |
| `TestFinding_Invisible_ProxyHeadersStayAtTheProxy` | **fail** | pass |
| `TestWorks_Edge_RequestAddressedToTheProxyItself` | pass | pass |
| `TestFinding_Edge_TunnelRequestAndTLSHelloInOneWrite` | **fail** | pass |
| `TestFinding_Edge_TunnelToAddress_NameInTLSHello` | **fail** | pass |
| `TestFinding_Edge_HTTP_ClientsDoNotShareAnOriginConnection` | **fail** | pass |
| `TestFinding_Edge_UpgradeToAnotherProtocol` | **fail** | pass |
| `TestFinding_Edge_OriginSpeaksFirstInsideTLS` | **fail** | pass |
| `TestWorks_Edge_TwoRequestsSentBeforeTheFirstAnswer` | pass | pass |
| `TestWorks_Edge_HEADKeepsItsContentLength` | pass | pass |
| `TestFinding_Edge_WSS_PingBetweenFragments` | **fail** | pass |
| `TestFinding_Edge_UpIsReportedOnlyWhenListening` | **fail** | pass |
| `TestWorks_Edge_WSS_MessageSizesAtTheLengthBoundaries` | pass | pass |
| `TestWorks_Edge_WSS_ManyConnectionsAtOnce` | pass | pass |
| `TestWorks_Edge_HTTPS_ManyNewConnectionsAtOnce` | pass | pass |
| `TestFinding_Edge_UnderLoad_RequestWithoutBodyStaysWithoutBody` | pass | pass |
| `TestWorks_Edge_GarbageOnTheProxyPort` | pass | pass |
| `TestWorks_Edge_WSS_SilentForAWhile` | pass | pass |
| `TestFinding_Edge_OriginAnswersWhileTheClientStillUploads` | **fail** | pass |
| `TestFinding_Edge_EndlessResponse` | **fail** | pass |
| `TestFinding_Cert_OpenSSLAcceptsTheLeaf` | **fail** | pass |
| `TestWorks_RealClient_Curl` | pass | pass |
| `TestFinding_RealClient_Curl` | **fail** | pass |
| `TestFinding_Edge_BodyThatEndsWithTheConnection` | **fail** | pass |
| `TestWorks_Edge_ClientGoodbyeReachesTheOrigin` | pass | pass |
| `TestWorks_Edge_UnusualButLegalResponses` | pass | pass |
| `TestFinding_Edge_FullURLInsideTheTunnel` | **fail** | pass |
| `TestWorks_Edge_WSS_MemoryStaysFlatOverManyMessages` | pass | pass |
| `TestFinding_Edge_IPv6Address` | **fail** | pass |
| `TestFinding_Edge_TunnelToAddress_OriginIsAskedForTheName` | **fail** | pass |
| `TestFinding_LongRun_NothingAccumulates` | **fail** (10-minute run) | pass (10-minute and 2-minute run) |
| `TestFinding_Plain_HeadLineAsLongAsTheReadBuffer` | **fail** | pass |
| `TestFinding_Plain_AfterAnAnswerItCannotRead_NothingMoreGoesToThatOrigin` | **fail** | pass |
| `TestFinding_Log_BodyCutAfterUnpackingOrInsideACharacter` | **fail** | pass |
| `TestFinding_Plain_OriginSilentForEver_ClientGone_IsReleasedInTheEnd` | not run | pass (2-minute run) |

### `e2e_reader_test.go`: the log reader, the parent contract

| Test | 1.0 | 2.0 |
|---|---|---|
| `TestWorks_Log_OrderFollowsTheTraffic` | pass | pass |
| `TestWorks_Log_BodyLimitCutsTheLogOnly` | **fail** | pass |
| `TestWorks_Log_TunnelEntryForWhatIsNotRead` | **fail** | pass |
| `TestWorks_Log_InterimResponse` | **fail** | pass |
| `TestWorks_Log_WSS_CompressedMessagesThatBuildOnEachOther` | **fail** | pass |
| `TestWorks_Plain_IdleConnectionEndsWhenTheOriginEndsIt` | **fail** | pass |
| `TestWorks_ParentPid_ProxyEndsWhenTheParentIsGone` | **fail** | pass |
| `TestWorks_ParentDoesNotRead_TrafficGoesOnAndTheLossIsReported` | **fail** | pass |
| `TestWorks_LongRequestLineAndLargeHead` | **fail** | pass |
| `TestFinding_Log_ABodyTheReaderCannotFollowIsReported` | **fail** | pass |
| `TestFinding_Log_RequestsWithoutResponsesDoNotPileUp` | **fail** | pass |
| `TestFinding_Log_RequestWithoutHostHeaderHasItsURL` | **fail** | pass |

## Speed and memory

Measured with the load program in [`bench/`](bench), which also describes each measurement and what the figures do
not show. Five subjects: no proxy, version 2.0, version 1.0, mitmdump 12.3.2 as shipped, and mitmdump with
`stream_large_bodies=1`, the last two behind [`compare/mitmdump`](compare/mitmdump).

Three rounds; in each round every subject ran once, so that a disturbance of the machine falls on one round of every
subject. Each cell is the median of the three runs with the lowest and the highest in brackets. The proxy ran on two
processor cores, the load program and the origin on four others, in one container without network (loopback only).
All traffic is HTTPS on HTTP/1.1.

| Figure | No proxy | 2.0 | 1.0 | mitmdump | mitmdump, streaming |
|---|---:|---:|---:|---:|---:|
| One request on an open connection, median (µs) | 30.0 (30.0–35.3) | 67.1 (67.1–67.6) | 140 (140–140) | 538 (537–540) | 626 (622–626) |
| … added by the proxy (µs) | – | 37.1 | 110 | 508 | 596 |
| … p90 (µs) | 35.9 (35.8–40.7) | 76.9 (76.6–77.0) | 152 (152–152) | 557 (556–560) | 644 (639–644) |
| … p99 (µs) | 46.0 (45.1–53.3) | 128 (124–130) | 174 (173–183) | 750 (749–759) | 839 (836–842) |
| … proxy processor time per 10,000 requests (s) | – | 0.570 (0.570–0.575) | 1.21 (1.21–1.22) | 5.43 (5.42–5.46) | 6.33 (6.28–6.33) |
| … proxy peak memory (MiB) | – | 11.8 (11.8–11.8) | 12.6 (12.6–12.8) | 80.9 (80.7–81.2) | 80.7 (80.7–80.7) |
| 50 connections for 10 s, requests per second | 159,640 (158,978–159,667) | 54,541 (53,804–54,597) | 20,958 (20,866–20,973) | 2,326 (2,302–2,329) | 1,955 (1,938–1,983) |
| … p99 (µs) | 893 (886–893) | 3,020 (2,960–3,189) | 6,126 (5,869–6,137) | 40,529 (39,821–42,472) | 44,250 (43,909–46,059) |
| … proxy processor time per 10,000 requests (s) | – | 0.329 (0.329–0.330) | 0.893 (0.891–0.896) | 4.30 (4.29–4.34) | 5.12 (5.04–5.16) |
| … proxy peak memory (MiB) | – | 26.3 (26.2–26.8) | 14.7 (14.7–14.8) | 93.9 (93.9–94.4) | 93.0 (92.9–93.2) |
| New connections one after another, per second | 678 (673–687) | 344 (343–345) | 251 (249–251) | 213 (213–214) | 212 (212–212) |
| … median for one (µs) | 1,442 (1,423–1,453) | 2,894 (2,885–2,906) | 3,987 (3,973–3,997) | 4,572 (4,552–4,593) | 4,595 (4,588–4,598) |
| New connections, 20 at a time, per second | 2,544 (2,493–2,573) | 1,307 (1,281–1,323) | 1,099 (1,081–1,104) | 351 (342–353) | 340 (339–341) |
| First connection to a new host, median (µs) | 1,314 (1,309–1,354) | 3,704 (3,688–3,705) | 35,266 (34,930–48,071) | 4,808 (4,792–4,824) | 4,895 (4,883–4,942) |
| … slowest of 20 (µs) | 1,641 (1,444–1,642) | 3,995 (3,984–4,083) | 115,030 (82,625–125,914) | 6,749 (6,617–6,817) | 6,635 (6,616–6,963) |
| Download of 256 MiB, MiB per second | 1,960 (1,943–1,966) | 904 (890–911) | 238 (238–240) | 211 (207–212) | 594 (591–595) |
| … proxy peak memory (MiB) | – | 18.8 (18.6–20.4) | 1,350 (1,349–1,350) | 842 (839–843) | 81.0 (81.0–81.0) |
| Upload of 256 MiB, MiB per second | 1,910 (1,892–1,938) | 934 (917–936) | 180 (178–180) | 207 (206–273) | 605 (597–605) |
| … proxy peak memory (MiB) | – | 18.9 (17.6–19.2) | 1,607 (1,607–1,607) | 842 (841–1,097) | 81.1 (80.9–82.1) |
| WebSocket echo, messages per second | 73,901 (73,791–73,918) | 19,333 (19,283–19,411) | 16,834 (16,561–16,959) | 3,757 (3,740–3,778) | 3,702 (3,693–3,760) |
| … median (µs) | 13.3 (13.2–13.3) | 50.1 (49.9–50.3) | 59.4 (59.0–59.4) | 264 (262–265) | 268 (263–268) |
| … p99 (µs) | 19.9 (19.8–19.9) | 86.8 (86.5–89.0) | 67.5 (65.2–76.5) | 291 (290–294) | 298 (297–302) |

Reading it:

- **A request on an open connection** takes 37 µs longer through 2.0 than without a proxy; 1.0 added 110 µs.
- **A new connection** costs two TLS handshakes instead of one. 2.0 makes one key for all host certificates of a run
  and one certificate per host; 1.0 made a key per host, which is the 35 ms at first contact.
- **Large bodies** pass 2.0 at about half the speed of no proxy, with 19 MiB of memory. 1.0 and mitmdump as shipped
  hold the body: 1.3 to 1.6 GiB and 0.8 GiB for 256 MiB.
- **Where 1.0 is ahead:** memory with 50 connections open (15 against 26 MiB) and the slowest hundredth of WebSocket
  echoes (68 against 87 µs).
- **mitmdump** used about one processor core in these runs and runs the adapter's Python addon for every message,
  which is part of its figures. It is built to let scripts change traffic; these figures are the price of that in this setting, not a
  verdict on it.
- Without a proxy the load program and the origin use all of their four cores in the row "50 connections for 10 s",
  so that figure is the capacity of the test stand.

The benchmark found one fault, fixed before these figures were taken: with a certificate authority that ends within
a day, the proxy made a new host certificate for every connection (`TestFinding_HTTPS_LeafIsMadeOncePerHost`). It
also showed that the `go` line in `go.mod` decides which key exchange Go 1.27 picks between two of its own TLS
endpoints: P-384 with the old line `go 1.23.1`, X25519MLKEM768 with `go 1.24` and with `go 1.26` (checked with a
program of twenty lines, not in this repository). Before the fix and with the old line a new connection cost 4.7 ms;
now it costs 2.9 ms.

## On Windows

The test stand reads `/proc` and runs on Linux. On Windows the proxy was run with real clients in a virtual machine
(Windows Server 2019, .NET Framework 4.7.2), started in a folder without `ca.crt` and `ca.key`:

The column for 1.0 is from 25 December 2026, the one for 2.0 from 26 December; the last but one row was run for
both on 26 December.

| Client | 1.0 | 2.0 |
|---|---|---|
| Start without authority files | not run on Windows (on Linux it does not start) | creates its authority; the clients below trust it after it is imported |
| `HttpWebRequest` GET | works; the origin sees `Go-http-client/1.1` as user agent | works; the origin sees what the client sent |
| `HttpWebRequest` POST of 100 bytes, default settings (`Expect: 100-continue`) | times out after 8 s (50 ms without the proxy) | 3 ms |
| `HttpWebRequest` POST of 2 MiB, default settings | not run | works, 28 ms |
| `ClientWebSocket` echo and close over TLS | works | works |
| Origin that cannot be reached | not run | `(502) Bad Gateway` |
| The proxy after its parent is gone | output closed, then 3 requests, none of them answered: still running, and still listening | with `-parent-pid`: ends 71 ms after the parent; without it: ends at the first request after its output was closed |
| `curl.exe` 7.83.1 (Schannel) | refuses the certificate: no revocation list (`0x80092012`); works with `--ssl-no-revoke` | the same |

## Next to mitmproxy

70 of the tests are about what client and origin see. They were run against `mitmdump` 12.3.2 (the vendor's
standalone Linux build, in a container without network) behind the adapter in
[`compare/mitmdump`](compare/mitmdump), which turns this proxy's command line into mitmdump's and writes this proxy's
log lines from an addon. The other 29 tests are about this proxy's own command line, start and log, or record an
observation; they would measure the adapter and are not counted. The list is in `compare/mitmdump/not-compared.txt`
and was written before the first run.

| | MicroMITMProxy 2.0 | MicroMITMProxy 1.0 | mitmdump as shipped | mitmdump, `stream_large_bodies=1` |
|---|---|---|---|---|
| Traffic tests passed, of 70 | 70 | 30 | 55 | 59 |
| Bodies in the log | yes | yes | yes | no |
| Start until it reports its port (five starts) | 22 to 63 ms | | 597 to 605 ms, through the adapter | |
| Memory at rest | 8 MiB | | 78 MiB (two processes) | |

The start of this proxy includes making one RSA key. mitmdump's time includes the adapter's shell script and its
check for the port every 25 ms.

The differences, one by one ("both" = as shipped and with streaming). The column "Without a proxy" is filled where
the test ran the same exchange without a proxy; in the other rows the test compares with what its origin sent.

| # | Situation | Without a proxy | MicroMITMProxy | mitmdump | Setting |
|---|---|---|---|---|---|
| 1 | Origin answers 413 while the client still uploads | 413 at once | 413 at once | nothing within 6 s | as shipped |
| 2 | Response without end (live stream) | | arrives as sent | nothing within 3 s, memory +39 MiB | as shipped |
| 3 | Server-sent events, two events 1.5 s apart | | first event at once | both together after 1.5 s | as shipped |
| 4 | 64 MiB body, down and up | | memory +6 and +6 MiB | memory +291 and +310 MiB | as shipped |
| 5 | 128 MiB through one WebSocket | | 21 → 19 MiB | 106 → 347 MiB | both |
| 6 | `103 Early Hints` before the final response | | client gets both | client times out | both |
| 7 | Chunked response with a trailer field | | unchanged | as shipped: `502 Bad Gateway`; with streaming: the last chunk and the trailer are missing | both |
| 8 | Plain request with `Proxy-Authorization` and `Proxy-Connection` | | stay at the proxy | sent on to the origin | both |
| 9 | Origin closes its idle connection after 0.5 s (plain HTTP) | | the client's connection ends too | still open after 5 s | both |
| 10 | Body that ends with the connection; origin says the TLS goodbye | goodbye arrives | goodbye arrives | body arrives, no goodbye | both |
| 11 | Request addressed to the proxy itself, the address written as `0.0.0.0` or as one number (`2130706433`) | | in the log once | sends the request to itself: 507 times in the log within 7 s (with the address written as usual: once) | both |
| 12 | Response with `Transfer-Encoding` and `Content-Length` | | unchanged | `502`, on purpose | both |
| 13 | Plain HTTP response with a header line without a colon | | arrives as sent; the connection is not used again | `502 Bad Gateway` | both |
| 14 | Certificate subject | | the host asked for | copy of the origin certificate's subject | both |
| 15 | Request line of 40,000 characters; request head of 2 MiB | | both arrive; the line is logged, the head is reported as too large to read | both arrive; fails only this proxy's log check | both |

Rows 12 to 15 are not faults of mitmproxy. Rows 12 and 13 are its protection against request smuggling, which a proxy
that rebuilds messages needs and one that carries bytes does not. Rows 14 and 15 check choices of this proxy.

What this comparison does not show: mitmproxy reads HTTP/2 and HTTP/3, changes and scripts traffic, has an interactive
and a web interface, unpacks brotli and zstd, and runs as a transparent or reverse proxy. MicroMITMProxy does none of
that. The tests were written for the requirement "as if the proxy was not there", on one machine, over loopback, with
one version of each program. Speed and memory of both are in the table under "Speed and memory".

## What is not tested

- macOS (it builds).
- A real Microsoft Teams session, browsers, and clients that speak only HTTP/2.
- Runs longer than ten minutes.
- Speed over a real network. The benchmark runs over loopback on one machine.
