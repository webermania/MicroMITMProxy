#!/bin/bash
# Time from process start until the "up" line, and memory at rest two seconds later, for MicroMITMProxy
# and for mitmdump behind the adapter. Five starts each. Linux; needs openssl, and mitmdump on the PATH.
# It measures and ends only the processes it started itself.
#
#   compare/mitmdump/start-time.sh ./MicroMITMProxy
set -u
ours=$(realpath "${1:?usage: start-time.sh <path to MicroMITMProxy>}")
here=$(cd "$(dirname "$0")" && pwd)
mitmdump=$(command -v mitmdump) || { echo "mitmdump is not on the PATH" >&2; exit 127; }
work=$(mktemp -d) && cd "$work" || exit 1
trap 'rm -rf "$work"' EXIT
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -days 2 -subj "/CN=start time test CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" 2>/dev/null

# The process and everything it started.
tree() {
  local pid=$1 child
  echo "$pid"
  for child in $(pgrep -P "$pid"); do tree "$child"; done
}

# measure <name> <program whose processes are counted> <command...>
measure() {
  local name=$1 program=$2; shift 2
  for i in 1 2 3 4 5; do
    : > out.log
    local start; start=$(date +%s%N)
    "$@" > out.log 2>/dev/null &
    local started=$! ms=""
    while [ $(( ($(date +%s%N) - start) / 1000000 )) -lt 20000 ]; do
      if grep -q '"type":"up"' out.log 2>/dev/null; then ms=$(( ($(date +%s%N) - start) / 1000000 )); break; fi
      kill -0 "$started" 2>/dev/null || break
      sleep 0.002
    done
    if [ -z "$ms" ]; then
      echo "$name start $i: no \"up\" line within 20 s" >&2
      kill -9 $(tree "$started") 2>/dev/null; wait 2>/dev/null
      return 1
    fi
    sleep 2
    local rss=0 n=0 pid all; all=$(tree "$started")
    for pid in $all; do
      # the adapter's own helpers (a shell, sleep) are not part of what is measured
      [ "$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | cut -d' ' -f1)" = "$program" ] || continue
      rss=$(( rss + $(awk '/^VmRSS/{print $2}' "/proc/$pid/status" 2>/dev/null || echo 0) ))
      n=$(( n + 1 ))
    done
    echo "$name start $i: up after $ms ms; at rest after 2 s: $rss kB in $n processes"
    kill -9 $all 2>/dev/null; wait 2>/dev/null; sleep 0.4
  done
}
measure MicroMITMProxy "$ours" "$ours"
measure mitmdump "$mitmdump" "$here/run.sh"
