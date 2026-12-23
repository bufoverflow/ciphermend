#!/usr/bin/env bash
# The model receives only a read-only weights file and a private socket directory.
set -euo pipefail
umask 077
model=Qwen3-4B-Q4_K_M
rev=bc640142c66e1fdd12af0bd68f40445458f3869b
source="https://huggingface.co/Qwen/Qwen3-4B-GGUF/resolve/$rev/$model.gguf"
weights=7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5
image=ghcr.io/ggml-org/llama.cpp@sha256:21ca0d5996b9044230b7c1d8837be7d29ded897f8864cd8c92658c81f5af4907
work="$RUNNER_TEMP/ciphermend-inference"
mkdir -m 700 "$work" "$work/socket"
cd "$work"
curl -q --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
  --max-filesize 2497280256 --max-time 300 --retry 2 --output model.gguf "$source"
echo "$weights  model.gguf" | sha256sum -c -
docker pull --platform linux/amd64 "$image"
docker run -d --name ciphermend-inference --pull=never --platform linux/amd64 \
  --network none --cap-drop ALL --security-opt no-new-privileges --read-only \
  --memory 4g --cpus 2 --pids-limit 96 --user "$(id -u):$(id -g)" \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=32m -e HOME=/tmp \
  --mount "type=bind,src=$work/model.gguf,dst=/model.gguf,readonly" \
  --mount "type=bind,src=$work/socket,dst=/socket" \
  "$image" --model /model.gguf --alias "$model" --host /socket/inference.sock \
  --threads 2 --ctx-size 2048 --parallel 1 --no-webui > container-id
for _ in {1..60}; do
  if curl -q -fs --max-time 2 --unix-socket socket/inference.sock http://localhost/v1/models |
      jq -e --arg model "$model" '(.data|length)==1 and .data[0].id==$model' >/dev/null; then
    echo "Ready: $model (verified weights, isolated CPU, no network)"
    exit 0
  fi
  test "$(docker inspect -f '{{.State.Running}}' ciphermend-inference)" = true || break
  sleep 1
done
echo "::error::Pinned inference server failed readiness."
docker logs --tail 12 ciphermend-inference
exit 1
