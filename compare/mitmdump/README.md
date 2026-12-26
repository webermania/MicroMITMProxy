# The same tests against mitmdump

An adapter that lets this repository's tests and benchmark run against `mitmdump` (mitmproxy) in place of
MicroMITMProxy. It exists to answer one question with a measurement: what do client and origin see through each of
the two?

| File | What it does |
|---|---|
| `run.sh` | Takes this proxy's command line, starts `mitmdump` with the matching options, hands it the test's certificate authority and the origin authority it may trust |
| `run-stream.sh` | The same with `stream_large_bodies=1`: bodies are passed on while they arrive and are not in the log |
| `jsonlog.py` | A mitmproxy addon that writes this proxy's log lines (`up`, `http_request`, `http_response`, `websocket_message`, `error`), with bodies cut at the same limit as this proxy cuts them (`-log-body-limit`, 1 MiB unless set) |
| `start-time.sh` | Measures the time from start until the port is reported, and the memory at rest, for both proxies |
| `not-compared.txt` | The tests that are left out, with the reason |

```console
$ export PATH=/path/to/mitmproxy:$PATH        # the folder that holds mitmdump
$ E2E_PROXY_BINARY=$PWD/compare/mitmdump/run.sh        go test -count=1 -v . > mitmdump.log
$ E2E_PROXY_BINARY=$PWD/compare/mitmdump/run-stream.sh go test -count=1 -v . > mitmdump-stream.log
$ go build -o bench/bench ./bench && bench/bench -proxy compare/mitmdump/run.sh > mitmdump.json
```

The results in [`TESTING.md`](../../TESTING.md#next-to-mitmproxy) were made with mitmproxy 12.3.2, the vendor's
standalone Linux build, in a container without network access.

What the adapter costs is part of mitmdump's figures: the addon runs in Python inside mitmdump and writes every
message as a JSON line, which mitmdump on its own would not do.
