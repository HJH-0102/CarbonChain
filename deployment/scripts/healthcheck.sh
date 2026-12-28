#!/usr/bin/env sh
set -eu
curl -fsS http://127.0.0.1:${API_HOST_PORT:-18081}/api/health >/dev/null
for port in 18545 18546 18547 18548; do
  curl -fsS -H 'content-type: application/json' \
    --data '{"jsonrpc":"2.0","method":"net_version","params":[],"id":1}' \
    "http://127.0.0.1:${port}" >/dev/null
done
echo "CarbonChain health: PASS"
