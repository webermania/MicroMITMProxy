# MicroMITMProxy

A debugging proxy for developers who start it from their own program: one binary, loopback only, and everything that
passes through it (HTTP, HTTPS, WebSocket, WebSocket over TLS) comes out on stdout as one JSON line per message.

It carries the bytes unchanged and reads a copy. Client and server get what the other side sent, when it was sent; the
log can be slow, cut or unread, and the traffic goes on. It stays small while it does this: about 8 MiB of memory,
steady over long runs, and tens of microseconds added to a request.

[![CI](https://github.com/webermania/MicroMITMProxy/actions/workflows/ci.yml/badge.svg)](https://github.com/webermania/MicroMITMProxy/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/webermania/MicroMITMProxy/v2.svg)](https://pkg.go.dev/github.com/webermania/MicroMITMProxy/v2)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

```console
$ ./MicroMITMProxy -port 8080 &
$ curl --proxy http://127.0.0.1:8080 --cacert ca.crt https://example.com/
<!doctype html><html lang=en><head><meta charset=utf-8>…
```

What the proxy wrote to stdout meanwhile (wrapped and shortened here for reading):

```json
{"type":"info","corrID":"-main-","body":"Created a certificate authority for this proxy in /tmp/ex: ca.crt
 (give it to the clients that shall trust the proxy) and ca.key (the private key, keep it to yourself).
 Valid until 2028-12-25, SHA-256 fingerprint 865D1B12…"}

{"type":"up","corrID":"-main-","body":"8080"}

{"type":"http_request","corrID":"21VEmY","direction":"request","method":"GET",
 "url":"https://example.com/",
 "header":{"Accept":["*/*"],"User-Agent":["curl/7.88.1"]},
 "clientAddr":"127.0.0.1:58784","serverAddr":"172.66.147.243:443","body":""}

{"type":"http_response","corrID":"21VEmY","direction":"response","method":"GET",
 "url":"https://example.com/","status":"200 OK","statusCode":200,
 "header":{"Content-Type":["text/html; charset=utf-8"],"Date":["Sat, 26 Dec 2026 11:09:01 GMT"],"Server":["cloudflare"],…},
 "clientAddr":"127.0.0.1:58784","serverAddr":"172.66.147.243:443",
 "body":"\u003c!doctype html\u003e\u003chtml lang=en\u003e…"}
```

`ca.crt` is the certificate authority the proxy created at this first start. Nothing else was set up.

## Who it is for

You have a test stand, a desktop tool or a service, and you want it to see the traffic of a client it controls: start
this binary as a child process, read its stdout, point the client at the port it reports.

It is **not** a tool for debugging by hand. It has no interface, it does not change or replay traffic, and it has no
scripting. For that, use [mitmproxy](https://mitmproxy.org/), which does all three well.

## Install

```console
$ go install github.com/webermania/MicroMITMProxy/v2@latest
```

Or take a binary for Linux, Windows or macOS from the [releases](https://github.com/webermania/MicroMITMProxy/releases).
A release binary is one static file of 6 to 7 MB, built from the Go standard library only.

To read TLS traffic the proxy needs a certificate authority that the client trusts:

- **Nothing prepared:** at its first start the proxy creates `ca.crt` and `ca.key` in its working directory and says so
  in the log, with the fingerprint. The key file is readable by your user only (file mode 0600; on Windows the
  permissions of the folder apply) and never leaves that folder.
- **Your own authority:** put `ca.crt` and `ca.key` (PEM, RSA key) into the working directory. They are used as they
  are.
- **One file to ship:** paste both into the two constants at the top of `MicroMITMProxy.go` and build. Files in the
  working directory still take precedence.

Give `ca.crt` to the client under test and to nothing else; see "Security notes".

## Use it from your program

The contract with the program that starts it:

1. Read stdout line by line. The line of type `up` carries the port in `body`; the proxy listens before it writes
   that line.
2. Point the client at `http://127.0.0.1:<port>` as its HTTP and HTTPS proxy, and give that client `ca.crt` to trust.
3. Pass `-parent-pid` so the proxy ends when your program is gone, however it ended.

```go
proxy := exec.Command("./MicroMITMProxy", "-parent-pid", strconv.Itoa(os.Getpid()))
out, _ := proxy.StdoutPipe()
if err := proxy.Start(); err != nil {
	log.Fatal(err)
}

lines := bufio.NewScanner(out)
lines.Buffer(make([]byte, 0, 64<<10), 8<<20) // one line holds a whole logged body
for lines.Scan() {
	var e entry // struct with the fields you need: type, corrID, method, url, statusCode, body
	if json.Unmarshal(lines.Bytes(), &e) != nil {
		continue
	}
	switch e.Type {
	case "up":
		fmt.Println("proxy listens on 127.0.0.1:" + e.Body) // hand this address to the client under test
	case "http_request":
		fmt.Println(e.CorrID, "->", e.Method, e.URL)
	case "http_response":
		fmt.Println(e.CorrID, "<-", e.StatusCode, e.Body)
	}
}
```

The complete program, with a client and a server to try it on, is in [`examples/parent`](examples/parent):

```console
$ go build -o MicroMITMProxy . && go run ./examples/parent ./MicroMITMProxy
proxy listens on 127.0.0.1:60108
ht05a6 -> GET https://127.0.0.1:38757/orders/42
client received: 200 OK {"id":42,"status":"open"}
ht05a6 <- 200 {"id":42,"status":"open"}
```

| Flag | Default | Meaning |
|---|---|---|
| `-port` | a free port from 49152 to 65535 | Port on `127.0.0.1`. The proxy never listens on another address. |
| `-parent-pid` | off | Process id of the program that started the proxy. The proxy ends when that process is gone. |
| `-log-body-limit` | 1048576 | Bytes of each body or WebSocket message written to the log. The traffic itself is never cut. |
| `-insecure-upstream` | off | Do not verify the certificates of origin servers. For test systems with self-signed certificates. |

## How it works

```text
                 carries bytes, unchanged, both directions at once
 client  <================================================================>  origin
            TLS session 1                 |                 TLS session 2
            (certificate from your CA)    | a copy          (origin's certificate, verified)
                                          v
                                 +-----------------+      one JSON line per request,
                                 |   log reader    | ---> response and WebSocket message
                                 | HTTP/1.1 and WS |      on stdout
                                 +-----------------+
```

- **Carrying.** What one side sends is forwarded as it arrives. Inside a `CONNECT` tunnel that holds TLS, the proxy
  ends the client's TLS session with a certificate for that host signed by your authority, opens a second session to
  the origin, and moves the decrypted bytes between the two. When one side ends or fails, the other side is ended the
  same way: an orderly end stays orderly, and a failure stays a failure (a reset on a plain connection; inside TLS an
  end without the TLS goodbye, which a client reports as an error). Nothing is collected first and nothing is rebuilt.
- **Reading.** A copy of the carried bytes goes to a reader that understands HTTP/1.1 and WebSocket. Because it reads
  a copy in the order the bytes were carried, a response is always logged after its request, without timers.
- **When the reader cannot follow.** If the bytes are not HTTP (or not TLS), the reader writes a `tunnel` entry and
  stops reading that connection. The connection itself goes on.
- **When nobody reads the log.** Log lines wait in a bounded queue. If your program does not read stdout, lines are
  dropped and counted, and the count is reported as soon as output flows again. A connection waits for the log at
  most once and for at most five seconds; after that it is carried without being read.

The one place where bytes are changed: a plain HTTP request sent to the proxy without `CONNECT` gets its request line
turned into the form an origin expects, and the headers meant for the proxy (`Proxy-Connection`, `Proxy-Authorization`)
stay at the proxy.

## The log

Every line is one JSON object with `type` and `corrID`. A request, its response and all WebSocket messages of the same
connection upgrade share one `corrID`.

| `type` | When | Fields beyond `type`, `corrID`, `body` |
|---|---|---|
| `up` | the proxy listens | `body` is the port |
| `http_request` | a request has been carried | `direction`, `method`, `url`, `header`, `clientAddr`, `serverAddr` |
| `http_response` | a final response has been carried | as above, plus `status`, `statusCode` |
| `http_interim_response` | a `1xx` response other than `100` and `101` (for example `103 Early Hints`) | as `http_response` |
| `websocket_message` | one complete message, either direction | `direction`, `messageType`, `url`, `clientAddr`, `serverAddr` |
| `tunnel` | a connection that is carried but not read, at its start and end | `event` (`open`/`close`), `url`, `clientAddr`, `serverAddr`, `bytesFromClient`, `bytesFromServer`, `durationMs`; `body` says why it is not read |
| `info`, `error` | about the proxy itself or one connection | |

- `body` is the text as sent. Bodies compressed with gzip or deflate are unpacked for the log only; WebSocket messages
  compressed with `permessage-deflate` likewise. Anything that is not valid UTF-8 is written as hex, and the entry then
  carries `"bodyHex":true`.
- When a body is longer than `-log-body-limit`, on the wire or once unpacked, the entry carries the first part,
  `"bodyTruncated":true` and in `bodyBytes` the size of the whole body as it was sent.
- `header` is the head as Go's HTTP parser hands it over, not a copy of the bytes: names in their usual spelling
  (`content-type` becomes `Content-Type`), and without `Host` (it is in `url`), `Transfer-Encoding` and `Trailer`. What is
  sent on is not affected by this.
- `"incomplete":true` marks a message whose connection ended before the message did.

## Limits

- **It reads HTTP/1.1 and WebSocket.** A client that offers HTTP/1.1 is given HTTP/1.1. A client that speaks only
  HTTP/2 is carried without being read (a `tunnel` entry). HTTP/3 runs over UDP and does not pass an HTTP proxy at all.
- **It is visible at the TLS level.** The client sees a certificate from your authority, and the origin sees the TLS
  fingerprint of Go, not of the client. A program that pins certificates will refuse the proxy, and client
  certificates do not pass.
- **It does not change, block, replay or script traffic.**
- **Bodies compressed with brotli or zstd** appear as hex in the log.
- **Time and size limits.** A connection in use has no time limit, however long it is silent. A new connection has 60
  seconds to send its first request (plain HTTP is then answered with `408`), dialling and TLS handshakes have 30
  seconds, and when one side has ended, the other may stay silent for two minutes. A request or response head of more
  than 1 MiB is carried but not read (`tunnel`); on plain HTTP such a request is refused with `400`. A connection on
  which more than 1,024 requests wait for their response is carried but no longer read.
- **Plain HTTP and an answer the proxy cannot follow.** Over plain HTTP one client connection can address several
  origins, so the proxy has to know where each response ends. When an origin sends a head it cannot read, the client
  gets that answer for as long as the origin sends, and the connection is closed after it.
- **Windows programs that check certificate revocation** (for example `curl.exe` with Schannel) refuse the proxy's
  certificates, because they name no revocation list. `curl.exe` works with `--ssl-no-revoke`.
- **When an origin's certificate cannot be verified**, the client's TLS handshake fails and the log has an `error`
  entry with the reason. An origin that cannot be reached at all is answered with `502` or `504`.
- The test stand runs on Linux. On Windows the proxy was run with real clients (see the table below). macOS builds
  and is not tested.

## Security notes

- **Whoever has `ca.key` can read the TLS traffic of every program that trusts `ca.crt`.** Give the certificate only
  to the client under test (`curl --cacert`, `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, the trust store of a test
  profile), and avoid the trust store of the operating system. If you do use it, remove the certificate when you are
  done. The authority the proxy creates is valid for two years and cannot create further authorities.
- **Versions before 2.0.0 of this repository contained a sample `ca.crt` and `ca.key`.** That private key is public.
  If you ever imported that certificate into a trust store, remove it; [`SECURITY.md`](SECURITY.md) says how to
  recognise it.
- Origin certificates are verified against the system's roots. `-insecure-upstream` switches that off and says so in
  the log.
- The proxy listens on `127.0.0.1` only and asks for no password. Every local program and user can send traffic
  through it, and that traffic appears in your log.
- The log contains everything: passwords, tokens, cookies. Treat stdout of the proxy like the traffic itself.
- Use it on your own traffic and on systems you are allowed to test.

To report a vulnerability, see [`SECURITY.md`](SECURITY.md).

## Tested and measured

The test stand is in this repository and treats the proxy as a black box: it builds the binary, starts it as a child
process, and talks to it over real sockets with certificates made for each run. Where the behaviour of the client
library could be the cause, a test runs the same exchange without the proxy first. Details, the full list and how to
repeat the figures: [`TESTING.md`](TESTING.md).

| What | Result |
|---|---|
| End-to-end tests | 99; 97 pass and the two long runs are started separately; also under Go's race detector (0 data races) and with Go 1.26 |
| The same tests against version 1.0 of this proxy | 41 of 99 pass; every test is listed with both results in `TESTING.md` |
| Mixed load (HTTP, HTTPS, WebSocket, failures) for two minutes, 1,818 rounds | memory 13 → 13 MiB, open descriptors 11 → 7 |
| The same kind of load for ten minutes (once, on an earlier build; 8,282 rounds) | memory 13 → 15 MiB, open descriptors 10 → 6 |
| Version 1.0 in its ten-minute run (the day before; 8,269 rounds) | memory 13 → 486 MiB, open descriptors 16 → 16,551 |
| A 64 MiB body, up or down | proxy memory +6 MiB |
| 128 MiB through one WebSocket connection | proxy memory 21 MiB after the first 8 MiB, 19 MiB at the end |
| 80 requests of 1 MiB with nobody reading stdout | all answered; 95 log lines dropped and reported |
| Start until it listens (five starts) | 22 to 63 ms |
| Memory at rest | 8 MiB |
| Clients on Windows, .NET Framework 4.7.2 | `HttpWebRequest` GET and POST (also with `Expect: 100-continue`), `ClientWebSocket` |

### What it costs

Measured with the load program in [`bench/`](bench), over loopback, the proxy on two processor cores, median of three
runs. "No proxy" is the same traffic sent straight to the origin.

| | No proxy | 2.0 | 1.0 |
|---|---:|---:|---:|
| One HTTPS request on an open connection, median | 30 µs | 67 µs | 140 µs |
| Requests per second on 50 connections | 159,640 | 54,541 | 20,958 |
| Processor time of the proxy per 10,000 of those requests | | 0.33 s | 0.89 s |
| New connection with TLS handshake and one request, median | 1.4 ms | 2.9 ms | 4.0 ms |
| First connection to a host the proxy has not seen, median | 1.3 ms | 3.7 ms | 35.3 ms |
| Download of 256 MiB | 1,960 MiB/s | 904 MiB/s | 238 MiB/s |
| Memory of the proxy during that download, peak | | 19 MiB | 1,350 MiB |
| WebSocket message and its echo, median | 13 µs | 50 µs | 59 µs |

1.0 is ahead in two figures: with 50 connections open it holds 15 MiB where 2.0 holds 26 MiB, and the slowest
hundredth of WebSocket messages takes 68 µs against 87 µs.

Loopback has no network delay, so these are the proxy's own costs at their most visible. Method, every figure with its
range, and the same measurements for mitmdump: [`TESTING.md`](TESTING.md#speed-and-memory).

### Next to mitmproxy, on the same tests

70 of the tests are about what client and origin see. The same 70 were run against `mitmdump` 12.3.2 behind a small
adapter ([`compare/mitmdump`](compare/mitmdump)) that speaks this proxy's command line and log format.

| | MicroMITMProxy | mitmdump, as shipped | mitmdump, `stream_large_bodies=1` |
|---|---|---|---|
| Traffic tests passed, of 70 | 70 | 55 | 59 |
| Request and response bodies in the log | yes | yes | no |

mitmproxy collects a message before it passes it on, so that scripts can change it; that is its purpose, and the price
is that live streams, early answers and large bodies behave differently than without a proxy. With
`stream_large_bodies=1` they flow, and in this comparison the bodies were then missing from the log, because the
adapter reads a body when the message is complete. This proxy never holds a message, so its log has the body either
way.

Four of mitmdump's 15 failures are not faults: it copies the origin certificate's subject, it answers `502` to a
response with two length headers and to one with a header line it cannot read, as protection against request
smuggling, and one test checks a log entry of this proxy. mitmproxy also reads HTTP/2 and HTTP/3, which this proxy
does not. Every difference, one by one: [`TESTING.md`](TESTING.md#next-to-mitmproxy).

Measured on 26 December 2026 unless a row says otherwise: Linux, AMD Ryzen 9 7900, Go 1.27.5, in containers limited to
6 cores.

## Build and test

```console
$ go build -ldflags="-X main.version=2.0.0" -o MicroMITMProxy .
$ go test -count=1 .                 # about two minutes
$ E2E_RACE=1 go test -count=1 .      # the same with the proxy built with Go's race detector
```

Go 1.26 or newer. The tests need `openssl` and `curl` on the path for a few cases and skip those without them. The
proxy itself has no dependencies; the tests use `gorilla/websocket` as an independent WebSocket implementation.

## What is in the repository

| Path | What it is |
|---|---|
| `MicroMITMProxy.go` | The proxy: one file, standard library only |
| `e2e_test.go`, `e2e_robust_test.go`, `e2e_reader_test.go` | The test stand. It starts the built proxy as a program and talks to it over real sockets: the basics; failures, kinds of connection and long runs; the log |
| `bench/` | The load program behind the figures on speed and memory |
| `compare/mitmdump/` | The adapter that puts mitmdump into the same test stand |
| `examples/parent/` | A program that starts the proxy and reads its log |
| `scripts/build-release.sh` | Builds the release binaries and their checksums |
| [`TESTING.md`](TESTING.md), [`CHANGELOG.md`](CHANGELOG.md), [`SECURITY.md`](SECURITY.md) | Every test with its result in 1.0 and 2.0; what changed; how to report a vulnerability |

## Background

Built to be started by another program that has to see the traffic of desktop clients over long sessions: many kinds
of connection, WebSocket over TLS, and failures passed on as they happen. The requirement behind version 2 was that
client and server behave as if the proxy was not there.

## Licence

MIT, see [`LICENSE`](LICENSE).
