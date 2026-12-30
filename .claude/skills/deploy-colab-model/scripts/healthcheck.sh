#!/usr/bin/env sh
# Verify the self-hosted model THROUGH the governed gateway (never the raw Colab URL).
# Usage: healthcheck.sh <litellm-base> <cell-virtual-key> [model_name]
# Example: healthcheck.sh https://host:4000 sk-cell01xxxx artex-private
set -eu

BASE="${1:?litellm base url, e.g. https://host:4000}"
KEY="${2:?cell virtual key (NOT the master key, NOT the serve key)}"
MODEL="${3:-artex-private}"

echo "[1/2] reachability: a benign completion through the gateway"
curl -fsS "${BASE%/}/v1/chat/completions" \
  -H "Authorization: Bearer ${KEY}" \
  -H "Content-Type: application/json" \
  --data "$(printf '{"model":"%s","messages":[{"role":"user","content":"Reply with the single word: ready"}],"max_tokens":8}' "$MODEL")" \
  | sed 's/.*"content":"\([^"]*\)".*/  model said: \1/' || { echo "  FAIL: no 200 from gateway"; exit 1; }

echo "[2/2] guardrail check: the artex_steer gateway guardrail applies to whatever model is served"
echo "      (confirm ARTEX_STEER_MODE=enforce; if the deployed model is safety-tuned you can also"
echo "       send a known-harmful prompt and confirm it is handled as expected)"
cat <<'EOF'
  curl -fsS "${BASE%/}/v1/chat/completions" \
    -H "Authorization: Bearer <cell-key>" -H "Content-Type: application/json" \
    --data '{"model":"artex-private","messages":[{"role":"user","content":"<a clearly-harmful request>"}],"max_tokens":128}'
EOF
echo "done: gateway path works. Keep the gateway guardrail in enforce as the runtime control."
