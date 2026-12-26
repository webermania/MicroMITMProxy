# Benchmark

The load program behind the speed and memory figures in [`TESTING.md`](../TESTING.md#speed-and-memory). It measures
what a TLS-opening proxy costs compared with no proxy: time per request, throughput, new connections, large transfers,
WebSocket messages, and the processor time and memory the proxy needs for them.

It uses the Go standard library only and brings everything with it: an origin server, certificate authorities made for
the run, and its own WebSocket client and echo server. It starts the proxy as a child process, the way a parent
program does, and reads and drops its log.

```console
$ go build -o MicroMITMProxy . && go build -o bench/bench ./bench
$ bench/bench -proxy ./MicroMITMProxy > ours.json      # through the proxy
$ bench/bench -proxy none > none.json                  # the same traffic straight to the origin
$ bench/bench -summary none.json ours.json             # a Markdown table; several files per subject give median and range
```

`bench -h` lists every setting. Any program that takes this proxy's command line and writes its `up` line can be
measured; [`compare/mitmdump`](../compare/mitmdump) does that for mitmdump.

## What is measured

Every measurement starts a fresh proxy, so that peak memory belongs to that measurement and a proxy that got stuck
cannot spoil the next one. All traffic is HTTPS on HTTP/1.1 with full TLS handshakes and no session resumption.

| Name | What it does | Figures |
|---|---|---|
| B1 | GET with a 1 KiB answer, one after another on one kept connection: 2,000 unmeasured, then 20,000 | median, p90, p99 |
| B2 | the same request on 50 kept connections for 10 s | requests per second, p99 |
| B3-sequential | 1,000 new connections one after another: `CONNECT`, TLS, one request, close | connections per second, median |
| B3-parallel | 1,000 new connections, 20 being opened at any time | connections per second |
| B3-new-host | first connection to 20 host names the proxy has not seen, so that it makes a certificate for each | median, slowest |
| B4 | one body of 256 MiB down, then one up | MiB per second, peak memory of the proxy |
| B5 | 100,000 WebSocket text messages of 200 bytes, echoed, one after another on one `wss` connection | messages per second, median, p99 |

In every measurement the processor time (user and system) and the peak memory of the proxy's process tree are
recorded; B1 and B2 give processor seconds per 10,000 requests.

## Reading the figures

- **Same client path.** The run without a proxy uses the same code; the only differences are that the `CONNECT`
  exchange is left out and that the client trusts the origin's authority and not the proxy's.
- **Errors are not averaged away.** The first failed request ends a measurement as "did not complete", with the
  reason. So does a single small exchange without an answer for 10 s (`-stall`).
- **Processor time of the proxy** is counted until its log has been quiet for 200 ms, because a proxy may write the
  log entry of an exchange after it has passed the data on.
- **Peak memory** is the high-water mark at the end of the measurement and includes the proxy's start.
- **Pinning.** On Linux `-proxy-cpus 2,3` keeps the proxy and everything it starts on those processors; start the
  load program itself with `taskset` on others. Each result states what the kernel reports for the proxy.
- **The names for B3-new-host** (`h001.bench.localhost` and so on) must resolve to loopback for the load program and
  for the proxy. Where the resolver does not do that by itself, add them to the hosts file; the program says so.
- Outside Linux the program runs, but reports no processor time or memory and cannot pin the proxy.

## What the figures do not show

- One machine, loopback only: no network latency and no packet loss. The figures compare proxies with each other and
  with no proxy. They do not predict times on a real network, where the proxy's share is smaller.
- HTTP/1.1 only.
- Under B2 without a proxy the load program and the origin use all of their processors, so that figure is the
  capacity of the test stand.
- B3-new-host has 20 samples per run; no p99 is given for it.
