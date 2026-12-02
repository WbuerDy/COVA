#!/usr/bin/env bash
# Single-A6000 Qwen3.6-27B service. Does not start or resume experiments.
# Run under a durable session (for example setsid with redirected logs).
set -euo pipefail
ELSA_RUN_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"

# Fail before loading weights when another service already owns this endpoint.
"$ELSA_RUN_ROOT/.venv-vllm/bin/python" -B - <<'PY'
import socket
with socket.socket() as probe:
    probe.settimeout(2)
    if probe.connect_ex(('127.0.0.1', 8127)) == 0:
        raise SystemExit('Port 8127 is already in use; existing service retained.')
PY

export VLLM_USE_FLASHINFER_SAMPLER=0
exec "$ELSA_RUN_ROOT/.venv-vllm/bin/python" -m vllm.entrypoints.cli.main serve \
  /data/d2026dy/Workspaces/model/Qwen3.6-27B-FP8 \
  --served-model-name Qwen3.6-27B-FP8 \
  --host 127.0.0.1 --port 8127 --dtype bfloat16 \
  --generation-config vllm --max-model-len 98304 \
  --max-num-seqs 1 --max-num-batched-tokens 512 \
  --gpu-memory-utilization 0.95 --seed 42 \
  --no-enable-prefix-caching --reasoning-parser qwen3 --language-model-only \
  --compilation-config '{"mode":0,"cudagraph_mode":"FULL_DECODE_ONLY","cudagraph_capture_sizes":[1]}'
