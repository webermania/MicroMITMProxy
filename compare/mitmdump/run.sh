#!/bin/bash
# Stands in for MicroMITMProxy in the test stand and runs mitmdump (mitmproxy) in its place, so that
# the same tests can be run against both. It turns our command line into mitmdump's, hands over the
# test authority and the trusted origin authority, and loads jsonlog.py, which writes our log format.
here=$(cd "$(dirname "$0")" && pwd)
mitmdump=$(command -v mitmdump) || { echo "mitmdump is not on the PATH" >&2; exit 127; }
port=""; extra=(); limit=1048576                   # the proxy's own default for -log-body-limit
while [ $# -gt 0 ]; do
  case "$1" in
    -port|--port) port="$2"; shift 2 ;;
    -port=*|--port=*) port="${1#*=}"; shift ;;
    -insecure-upstream) extra+=(--ssl-insecure); shift ;;
    -log-body-limit) limit="$2"; shift 2 ;;          # applied by jsonlog.py, so that both logs carry the same
    -log-body-limit=*) limit="${1#*=}"; shift ;;
    -parent-pid) shift 2 ;;                          # no counterpart in mitmdump
    *) shift ;;
  esac
done
if [ -z "$port" ]; then
  for _ in $(seq 1 50); do
    # Above the range the system hands out to outgoing connections (32768-60999): mitmdump cannot
    # try another port when this one is taken in the meantime, as our proxy does.
    port=$(( 61000 + (RANDOM * 32768 + RANDOM) % 4500 ))
    (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null || break       # nothing answers there: free
  done
fi
conf=$(mktemp -d /tmp/mitm-conf.XXXXXX)
[ -f ca.key ] && [ -f ca.crt ] && cat ca.key ca.crt > "$conf/mitmproxy-ca.pem"
[ -n "${SSL_CERT_FILE:-}" ] && [ -f "$SSL_CERT_FILE" ] && extra+=(--set "ssl_verify_upstream_trusted_ca=$SSL_CERT_FILE")
# The vendor's build is a loader that starts the real program as a child. The test stand ends a proxy
# with SIGKILL, which the loader cannot pass on; this watcher ends the child when the loader is gone.
(
  exec >/dev/null 2>&1 </dev/null
  child=""
  # A killed loader stays in the process table until the test stand collects it, which the test
  # stand does only after the output is closed: so "gone" includes the state Z.
  while state=$(cut -d' ' -f3 "/proc/$$/stat" 2>/dev/null) && [ "$state" != "Z" ]; do
    [ -z "$child" ] && child=$(pgrep -P $$ -f "$mitmdump" | head -1)
    sleep 0.1
  done
  [ -n "$child" ] && kill -9 "$child"
  rm -rf "$conf"
) &
export ADAPTER_PORT="$port" ADAPTER_BODY_LIMIT="$limit"
# shellcheck disable=SC2086
exec "$mitmdump" -q --set confdir="$conf" --listen-host 127.0.0.1 --listen-port "$port" \
  -s "$here/jsonlog.py" "${extra[@]}" ${MITM_EXTRA:-}
