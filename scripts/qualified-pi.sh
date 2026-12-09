#!/usr/bin/env bash
# Optional production-smoke.sh hook for the actual Pi coding-agent distribution.
set -euo pipefail
worker=${1:?expected a running workload container}
modules=${QUALIFICATION_PI_MODULES:-$HOME/.pi/agent/install/releases/1.8.0/node_modules}
origin=${QUALIFICATION_MODEL_URL:-http://localhost:8000/v1}
model=${QUALIFICATION_MODEL_ID:-qwen38}
node_image=${QUALIFICATION_NODE_IMAGE:-node:22-bookworm-slim}
dir=$(cd "$(dirname "$0")" && pwd)
image=$(docker inspect -f '{{.Config.Image}}' "$worker")
workload_tls=$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/run/workload"}}{{.Source}}{{end}}{{end}}' "$worker")
[[ -n $workload_tls ]]
temp=$(mktemp -d)
relay=''
node_container=''
cleanup() {
    if [[ -s $temp/pi.cid ]]; then
        docker rm -f "$(cat "$temp/pi.cid")" >/dev/null 2>&1 || true
    fi
    if [[ -n $relay ]]; then
        kill "$relay" 2>/dev/null || true
        wait "$relay" 2>/dev/null || true
    fi
    if [[ -n $node_container ]]; then
        docker rm "$node_container" >/dev/null || true
    fi
    rm -rf "$temp"
}
trap cleanup EXIT
[[ -r $modules/@earendil-works/pi-coding-agent/dist/bundle/cli.js ]]
command -v jq rg timeout python3 >/dev/null
node_container=$(docker create --pull never --network none "$node_image")
docker cp "$node_container:/usr/local/bin/node" "$temp/node"
docker rm "$node_container" >/dev/null
node_container=''
chmod 0755 "$temp/node"
jq -n --arg model "$model" '{
    providers: {qualifier: {
        baseUrl:"http://qualification.invalid/v1", api:"openai-completions",
        apiKey:"qualification-placeholder", models:[{id:$model, name:$model,
          reasoning:false, input:["text"], contextWindow:8192, maxTokens:512,
          samplingParams:{temperature:0},
          compat:{supportsStore:false, supportsDeveloperRole:false}}]
    }}
}' >"$temp/models.json"
python3 "$dir/qualification-pi-relay.py" "$temp/model.sock" "$origin" "$model" &
relay=$!
for _ in {1..20}; do
    [[ -S $temp/model.sock ]] && break
    sleep .1
done
[[ -S $temp/model.sock ]]
run_status=0
timeout 120 docker run --rm --cidfile "$temp/pi.cid" --network "container:$worker" \
    --pull never --read-only --user 65534:65534 --cap-drop ALL \
    --security-opt no-new-privileges --pids-limit 128 \
    --tmpfs /tmp:rw,nosuid,nodev,noexec,size=32m,mode=1777 \
    --mount "type=bind,src=$workload_tls,dst=/run/workload,readonly" \
    --mount "type=bind,src=$modules,dst=/run/pi/node_modules,readonly" \
    --mount "type=bind,src=$dir/qualification-pi-tool.ts,dst=/run/qualification/qualification-pi-tool.ts,readonly" \
    --mount "type=bind,src=$dir/qualification-read.py,dst=/run/qualification/qualification-read.py,readonly" \
    --mount "type=bind,src=$temp/node,dst=/run/pi-node,readonly" \
    --mount "type=bind,src=$temp/models.json,dst=/run/pi-models.json,readonly" \
    --mount "type=bind,src=$temp/model.sock,dst=/run/pi-inference.sock,readonly" \
    -e HOME=/tmp \
    -e GATEWAY_URL=https://gateway.workload:8080 -e GATEWAY_TLS_CA=/run/workload/ca.pem \
    -e GATEWAY_TLS_CERT=/run/workload/client.pem -e GATEWAY_TLS_KEY=/run/workload/client.key \
    --entrypoint /bin/sh "$image" \
    -c 'mkdir -m 700 /tmp/pi && cp /run/pi-models.json /tmp/pi/models.json && exec /run/pi-node "$@"' \
    pi /run/pi/node_modules/@earendil-works/pi-coding-agent/dist/bundle/cli.js \
    --agent-dir /tmp/pi --provider qualifier --model "$model" --thinking off --mode json \
    --print --no-session --offline --no-approve --no-context-files --no-builtin-tools \
    --no-extensions --no-mcp --no-skills --no-prompt-templates --no-themes \
    --extension /run/qualification/qualification-pi-tool.ts \
    --system-prompt 'Use only the registered repository tool to obtain the requested live result.' \
    'Call rust_repository once. Then report the exact full repository name as plain text.' \
    >"$temp/transcript" 2>"$temp/errors" || run_status=$?
if rg -q 'agk_[0-9A-Za-z_-]{43}|-----BEGIN [A-Z ]*PRIVATE KEY-----' "$temp/transcript" "$temp/errors"; then
    printf 'Credential material detected in the Pi transcript\n' >&2
    exit 1
fi
if ((run_status)); then
    cat "$temp/errors" >&2
    exit "$run_status"
fi
if ! jq -e -s '
    ([.[] | select(.type == "tool_execution_end")] | length == 1)
    and any(.[]; .type == "tool_execution_end" and .toolName == "rust_repository"
        and .isError == false and any(.result.content[]; .text == "rust-lang/rust"))
    and any(.[]; .type == "message_end" and .message.role == "assistant"
        and any(.message.content[]; .type == "text" and (.text | gsub("^\\s+|\\s+$"; "")) == "rust-lang/rust"))
' "$temp/transcript" >/dev/null; then
    printf 'Pi did not report the expected tool result and final answer\n' >&2
    exit 1
fi
printf 'Pi called rust_repository and reported rust-lang/rust through the restricted workload namespace\n'
