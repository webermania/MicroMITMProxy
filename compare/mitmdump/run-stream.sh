#!/bin/bash
# mitmdump with body streaming switched on (every body larger than one byte is passed on while it
# arrives instead of being collected first). The test stand starts the proxy with a closed
# environment, so the option is set here and not by the caller.
export MITM_EXTRA="--set stream_large_bodies=1"
exec "$(dirname "$0")/run.sh" "$@"
