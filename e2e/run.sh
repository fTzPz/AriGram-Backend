#!/usr/bin/env bash
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
scratch=$(mktemp -d)
server_pid=
trap 'if [[ -n "$server_pid" ]]; then kill "$server_pid" 2>/dev/null || true; fi; rm -rf -- "$scratch"' EXIT
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=arigram.test' \
    -addext 'subjectAltName=DNS:arigram.test,IP:127.0.0.1' \
    -keyout "$scratch/test.key" -out "$scratch/test.crt" >/dev/null 2>&1
ARIGRAM_E2E_WORK="$scratch" PYTHONPATH="$root:${PYTHONPATH:-}" python3 "$root/e2e/fixture.py" > "$scratch/fixture.log" 2>&1 &
server_pid=$!
for ((attempt=0; attempt<50; attempt++)); do
    if curl --noproxy '*' --silent --fail --cacert "$scratch/test.crt" https://127.0.0.1:18443/health >/dev/null; then
        PYTHONPATH="$root:${PYTHONPATH:-}" python3 - "$scratch/test.crt" <<'PY'
import ssl
import sys
import httpx
from arigram.check_native import check_routes

with httpx.Client(base_url="https://127.0.0.1:18443", trust_env=False,
                  verify=ssl.create_default_context(cafile=sys.argv[1])) as client:
    check_routes(client)
print("Anonymous native route check passed over local HTTPS.")
PY
        node "$root/e2e/flow.cjs"
        exit
    fi
    if ! kill -0 "$server_pid" 2>/dev/null; then break; fi
    sleep .1
done
cat "$scratch/fixture.log" >&2
exit 1
