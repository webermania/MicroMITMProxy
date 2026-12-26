# Changelog

What changed in each version. Versions follow [semantic versioning](https://semver.org).

## 2.0.0

A rewrite with a different design. Version 1.0 received each message, rebuilt it and sent it on. Version 2.0 carries
the bytes unchanged and reads a copy for the log, so client and origin get what the other side sent, when it was sent.

The work started from end-to-end tests written against 1.0 as a black box. Of today's 99 tests 1.0 passes 41; nine of
those it fails check something that only 2.0 has. 2.0 passes all. [`TESTING.md`](TESTING.md) lists every test with
its result in both.

### Changes you have to act on

- **Origin certificates are verified.** 1.0 accepted any certificate from an origin. A test system with a self-signed
  certificate now needs `-insecure-upstream`.
- **No key pair in the repository.** 1.0 shipped a sample `ca.crt` and `ca.key`. If you imported that certificate
  anywhere, remove it; see [`SECURITY.md`](SECURITY.md). The proxy now creates its own authority on first start when
  it finds neither file. Your own `ca.crt` and `ca.key` keep working as before.
- **New log entry types.** `http_interim_response` and `tunnel` are new; entries can carry `bodyTruncated`,
  `bodyBytes`, `bodyHex` and `incomplete`. The fields of `http_request`, `http_response` and `websocket_message` are unchanged.
- **Module path** `github.com/webermania/MicroMITMProxy/v2`, so that `go install` works.

### Fixed (the tests that show each fault on 1.0 are listed in `TESTING.md`)

Traffic no longer changed by the proxy:

- Requests reached the origin with header names respelled, their order changed, `User-Agent: Go-http-client/1.1`
  added when the client sent none, and a body that had been collected first. They arrive as sent.
- A response without end (a live stream, server-sent events) never arrived; a streamed response arrived only when it
  was complete. Both arrive as they are sent.
- A POST with `Expect: 100-continue`, which .NET Framework sends by default, got no answer until the client's time
  limit. It now takes milliseconds.
- A response preceded by `103 Early Hints` or another interim response did not arrive: the client waited until its
  time limit.
- An origin that answers while the client still uploads (a `413`) was not heard until the upload was done.
- Plain HTTP: two clients could share one connection to the origin.
- WebSocket: compressed connections failed, a first message sent together with the handshake answer was lost, a ping
  between two fragments was dropped, plain `ws://` did not work.
- Protocol upgrades other than WebSocket, anything inside TLS that is not HTTP, and tunnels whose content is not TLS
  were broken. They are carried and reported as `tunnel`.
- IPv6 addresses and hosts given as IP addresses did not work.

Failures now reach the other side:

- When the origin's connection was lost, a WebSocket client was not told, and the other way round.
- An origin that cannot be reached over HTTPS gave the client a closed connection. It now gets `502` or `504`.
- When a client gave up, the connection to an origin that never answers stayed open.

Long runs and resources:

- Memory and open descriptors grew without limit: in a ten-minute run of mixed traffic 1.0 went from 13 to 486 MiB and
  from 16 to 16,551 open descriptors; 2.0 from 13 to 15 MiB and from 10 to 6.
- A 64 MiB body added 414 MiB (download) or 413 MiB (upload) to the proxy's memory. It now adds 6 MiB.
- On Windows the proxy went on running after the program that started it was gone. `-parent-pid` ends it.
- `up` could be reported for a port that the proxy then failed to open.

Certificates:

- Certificates made for a host copied the authority's subject, so OpenSSL and curl refused them as self-signed.

Dependencies:

- The proxy is built from the Go standard library only. 1.0 used two WebSocket libraries, one of them with a known
  vulnerability that the proxy's code reached (GO-2026-6940 in `github.com/gobwas/ws` 1.4.0). The tests use
  `gorilla/websocket` as an independent implementation to test against.

### Added

- `-parent-pid`, `-log-body-limit`, `-insecure-upstream`.
- Bodies compressed with gzip or deflate, and WebSocket messages compressed with `permessage-deflate`, are readable in
  the log.
- When the program that started the proxy does not read stdout, traffic goes on; dropped log lines are counted and
  reported.
- A `ca.crt` and `ca.key` that do not belong together, or a certificate that is no authority, are refused at the
  start with the reason. Before, every connection failed in its handshake.
- `examples/parent`: a program that starts the proxy and reads its log.
- `bench/`: the load program behind the figures in `TESTING.md`.

## 1.0.0

The version in this repository from September 2024 until 2.0.0.
