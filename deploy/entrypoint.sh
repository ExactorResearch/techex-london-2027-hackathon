#!/usr/bin/env bash
set -euo pipefail

PORT="${PORT:-8090}"
exec python /app/techex-london-2027-hackathon/scripts/launch_demo.py \
  --host 0.0.0.0 \
  --gateway-port "${PORT}" \
  --guard-port 8091 \
  --certainty-port 8092 \
  --target-port 8093
