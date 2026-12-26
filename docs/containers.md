# Run the gateway in Docker or Podman

**[Agent Gateway](../README.md)**  /  [All guides](guide.md)

Use this guide to choose a disposable demo or a restricted deployment. The bundled example is not a production trust policy; read the applicable restrictions before placing agents on a network.

**On this page:** [Build and test](#build-and-test) · [Start the demo manually](#start-the-demo-manually) · [Restricted Docker deployment](#restricted-docker-deployment)

The same [Dockerfile](../Dockerfile) builds on both engines. It compiles the locked Rust dependencies, then copies the binary into a Debian runtime image. The gateway runs as UID/GID `65534:65534`. The bundled configuration is a read-only GitHub demo, not a production policy.

## Build and test

Run from the repository root. Pick an engine; no Podman Compose provider is required.

```sh
engine=docker  # or podman
image=localhost/soulsteads-agent-gateway:poc
"$engine" build -t "$image" .
bash scripts/container-smoke.sh "$engine" "$image"
```

The smoke test requires `jq`, `openssl`, host DNS resolution for GitHub, and outbound access from the gateway to GitHub. It pins the resolved address only inside the test gateway. It creates and removes its own networks and containers. It verifies a permitted request, a denied route, an unreachable admin listener, a blocked direct public IPv4 connection, and key revocation. On Docker, use an engine with the `isolated` bridge gateway mode. With Podman, use Linux Podman with the Netavark network backend and a container init such as `catatonit`.

The script exits nonzero if the engine reports a cleanup error, even if all runtime checks passed. If rootless Podman reports a network-namespace teardown error, check for remaining resources named `agent-gateway-smoke-*` before rerunning. Do not prune a shared engine to clear a test error.

## Start the demo manually

Generate an admin key in a trusted shell. Keep it out of Git and out of the agent environment.

```sh
export GATEWAY_ADMIN_KEY=$(openssl rand -hex 32)
name=soulsteads-gateway
agents=soulsteads-agents
uplink=soulsteads-uplink

if [ "$engine" = docker ]; then
  docker network create --internal \
    --opt com.docker.network.bridge.gateway_mode_ipv4=isolated "$agents"
else
  podman network create --internal "$agents"
fi
"$engine" network create "$uplink"

"$engine" run -d --pull=never --name "$name" \
  --network "$agents" --network "$uplink" \
  --env GATEWAY_ADMIN_KEY \
  --env GATEWAY_AGENT_BIND=0.0.0.0:8080 \
  --env GATEWAY_ADMIN_BIND=127.0.0.1:8081 \
  --init --read-only --cap-drop ALL --security-opt no-new-privileges \
  "$image"
```

Attach agent containers **only** to `soulsteads-agents`. Within that network, agents call `http://soulsteads-gateway:8080` with their workload key. Do not give agents the uplink, a container-engine socket, or host networking. No ports are published by the example. The admin API is only reachable on loopback inside the gateway container; operate it with the trusted container CLI:

```sh
printf 'Authorization: Bearer %s\n' "$GATEWAY_ADMIN_KEY" |
  "$engine" exec -i "$name" curl -fsS -H @- \
    --json '{"agent":"demo-reader","routes":["rust-repo"],"ttl_seconds":120}' \
    http://127.0.0.1:8081/v1/keys
```

The response contains the workload key. Run this in a private terminal and give the agent only that key. Anyone who can inspect or control the gateway container is a trusted operator; in particular, the engine stores environment variables passed to the container. For the gateway's generated Python client, plain HTTP requires its explicit `--isolated-http` opt-in. Do not treat this demo network as a substitute for TLS when crossing a host or trust boundary.

To use a different policy, add a read-only mount at `/etc/agent-gateway/gateway.json` to the `run` command, for example `--volume "$PWD/gateway.local.json:/etc/agent-gateway/gateway.json:ro"`. The gateway's container UID must be able to read the file. On SELinux hosts, use `:ro,Z` with a dedicated copy of the config so relabeling does not affect shared files. Store secrets separately from the policy and pass the required environment variables to the gateway container only. Mount any OpenBao CA separately at the `ca_pem_file` path in the policy.

To remove this demo after detaching any agents:

```sh
"$engine" rm -f "$name"
"$engine" network rm "$agents" "$uplink"
unset GATEWAY_ADMIN_KEY
```

Docker users can also use the repository's [Compose file](../compose.yaml): generate `GATEWAY_ADMIN_KEY` as above and run `docker compose up -d --build`. The Compose service uses the same separate agent and uplink networks and leaves ports unpublished.

## Restricted Docker deployment

Use a Linux Docker Engine with isolated bridge gateway mode and kernel nftables support. Run each workload with its own container network namespace. Place one trust group on each internal bridge. Build with the same Dockerfile and use the packaged `restricted-network` entrypoint for both processes.

The trusted entrypoint installs a default-deny IPv4 and IPv6 packet policy before it starts either process. It then execs the workload or gateway as UID/GID `65534:65534` with an empty capability bounding set. A rule installation failure prevents the process from starting. The workload can initiate TCP only to the gateway's fixed address and port. The gateway accepts workload traffic on that address and limits new connections to its configured upstream IPv4 and TCP port pairs. Docker's embedded resolver and external DNS are blocked. Use static host entries for the gateway name and approved upstream names. The gateway still validates upstream HTTPS certificates and public destinations in application code.

Create a workload listener certificate with a SAN that matches its static DNS name and a separate client CA for workload certificates. Issue each sandbox a client certificate and key through the operator's workload PKI. Record the SHA-256 digest of each leaf certificate's DER encoding against the corresponding agent ID in a read-only TLS configuration.

```sh
openssl x509 -in workload.pem -outform DER | openssl dgst -sha256 -r
```

```json
{
  "chain": "/run/gateway/server.pem",
  "private_key": "/run/gateway/server.key",
  "client_ca": "/run/gateway/client-ca.pem",
  "workloads": {
    "<64 hexadecimal digits>": "demo-reader"
  }
}
```

Use a dedicated runtime mount for each identity's private key. Make the files readable by UID 65534 and keep the host directories private. Store the client CA signing key on the PKI side. Place TLS inputs in a mounted directory and replace the files atomically. Publish a complete new version of the chain, private key, and trust bundle at new file paths, then atomically replace the TLS JSON with the matching paths. Send `SIGHUP` to the gateway process on Unix to load the full snapshot. Use a container signal such as `docker kill --signal=HUP "$name"` when the gateway is the container process. A rejected snapshot keeps the previous configuration active and records a reload error. New TLS connections use the replacement server certificate and client trust bundle. Requests on existing connections are checked against the current client CA and fingerprint map. To rotate without interruption, temporarily trust both client CAs and map both leaf fingerprints to the agent. Remove the old trust and fingerprint after the workload switches. A key issued for the agent remains usable with its newly mapped certificate until expiration or revocation. A mapped workload can request a short-lived key for its own permitted routes through `POST /v1/workload/keys`. The client must present a valid certificate for the same workload when using the key. The admin listener binds to container loopback, with no published port. Admin operations use trusted container access or a separately secured operator access path.

Use a separate gateway instance per trust group. Give each instance its own agent bridge, fixed workload listener, workload CA and fingerprint map, operator database, admin socket, SSO proxy assertion key and authorization map, and distinct upstream credentials with separate custody permissions. Partition workload ingress and upstream egress at the network layer as part of this deployment. A suspension, policy revision, or account quota belongs to that instance. If a provider account must share a quota across workloads, place those workflows in the same trust group or enforce a separate provider-side budget.

Set the host paths and reserve unused network addresses before running the following example. `upstream_ip` is an operator-approved current IPv4 address for `api.github.com`. Pin all approved upstream address/port pairs in the entrypoint's comma-separated argument and provide a static host entry for each hostname. The route resolver uses fully qualified names with a trailing dot.

The gateway entrypoint enables the production profile and requires the managed operator database and workload TLS configuration. For a trusted classifier sharing the gateway namespace, bind its listener to `127.0.0.1` and add its exact endpoint, for example `127.0.0.1:9123`, to the gateway's egress pins. The entrypoint permits that TCP port on the gateway loopback interface only. Admin access in the example uses the private Unix socket.

```sh
docker network create --internal --subnet "$workload_cidr" \
  --opt com.docker.network.bridge.gateway_mode_ipv4=isolated restricted-agents
docker network create restricted-uplink

restricted=(--user 0:0 --cap-drop ALL --cap-add NET_ADMIN --cap-add SETPCAP \
  --cap-add SETUID --cap-add SETGID --security-opt no-new-privileges \
  --read-only --entrypoint /usr/local/bin/restricted-network)

docker run -d --name restricted-gateway "${restricted[@]}" \
  --network "name=restricted-agents,ip=$gateway_ip" \
  --network "name=restricted-uplink,gw-priority=1" \
  --add-host "api.github.com.:$upstream_ip" \
  --mount "type=bind,src=$gateway_tls_dir,dst=/run/gateway,readonly" \
  --mount "type=bind,src=$operator_state_dir,dst=/var/lib/gateway" \
  --mount "type=bind,src=$operator_socket_dir,dst=/run/operator" \
  -e GATEWAY_OPERATOR_DB=/var/lib/gateway/operators.sqlite3 \
  -e GATEWAY_ADMIN_SOCKET=/run/operator/admin.sock \
  -e GATEWAY_TLS_CONFIG=/run/gateway/tls.json -e GATEWAY_ADMIN_KEY \
  "$image" gateway "$gateway_ip:8080" "$upstream_ip:443" \
  soulsteads-agent-gateway /etc/agent-gateway/gateway.json

docker run --rm --name restricted-workload "${restricted[@]}" \
  --network "name=restricted-agents,ip=$workload_ip" \
  --add-host "gateway.workload:$gateway_ip" \
  --mount "type=bind,src=$workload_tls_dir,dst=/run/workload,readonly" \
  -e GATEWAY_URL=https://gateway.workload:8080 \
  -e GATEWAY_TLS_CA=/run/workload/ca.pem \
  -e GATEWAY_TLS_CERT=/run/workload/client.pem \
  -e GATEWAY_TLS_KEY=/run/workload/client.key \
  "$image" agent "$gateway_ip:8080" \
  curl --fail-with-body --noproxy '*' \
    --cacert /run/workload/ca.pem --cert /run/workload/client.pem \
    --key /run/workload/client.key \
    --json '{"routes":["rust-repo"],"ttl_seconds":120}' \
    https://gateway.workload:8080/v1/workload/keys
```

Set `operator_state_dir` to a dedicated persistent directory owned by the gateway UID with mode 0700. Create `operator_socket_dir` with owner gateway, the trusted ingress group, setgid, and mode 2750. Give the ingress process membership in that group and a read-only mount of the socket directory. Nginx can reach the admin API using an upstream with `server unix:/run/operator/admin.sock;` in place of the example's loopback backend. Keep OAuth2 Proxy and the TLS endpoint on the operator network. The workload receives only its own certificate directory. If plugins are configured, also mount their socket directories read-only. Use a separate private writable state volume for SQLite backups and verify a restore before rollout.

The last command returns the bearer key, so run it only as a private deployment check. A workload image can use the same entrypoint with its own runtime command. Keep shell access, engine sockets, host networking, startup capabilities and host mounts under operator control. Use `docker exec -u 65534:65534` if a test tool must run in the sandbox. Supply the certificate and key paths to the generated client using the environment variables shown above. Keep the bearer key in the workload process environment, and use it with the mapped certificate.

Run the qualification against the packaged image:

```sh
docker build -t soulsteads-agent-gateway:qualification .
bash scripts/production-smoke.sh soulsteads-agent-gateway:qualification
```

The Docker test uses disposable credentials and networks. It checks server trust, mandatory client authentication, certificate mapping, workload key binding, route scope, key revocation, and generated-client access to the GitHub demo route. Network probes exercise public IPv4, IPv6, direct and embedded DNS, a reachable peer, the admin port, and a reachable unapproved uplink fixture. A loopback classifier fixture qualifies reviewed operation, veto, and fail-closed behavior for invalid responses and a stopped classifier. Pass a trusted hook script as the second argument to run an additional workload in the same restricted namespace before teardown.

To qualify the actual Pi coding agent in that namespace, install Pi 1.8.0 and have the `node:22-bookworm-slim` image locally available. Set `QUALIFICATION_PI_MODULES` if your Pi distribution lives outside the default install path. Provide a local OpenAI-compatible streaming inference endpoint that supports tool calls. The defaults use `qwen38` at `http://localhost:8000/v1`. Override the model ID with `QUALIFICATION_MODEL_ID`.

```sh
QUALIFICATION_MODEL_URL=http://localhost:8000/v1 \
  bash scripts/production-smoke.sh soulsteads-agent-gateway:qualification scripts/qualified-pi.sh
```

This test mounts the Pi distribution with a disposable home directory and starts it with one read-only tool. The tool obtains a scoped key via mutual TLS and calls the generated client. Pi uses a Unix socket for the local model exchange. The relay forwards only the chat completions route to the configured loopback server. The test verifies the native Pi tool call and final answer, `rust-lang/rust`, from the live GitHub route, and checks the saved process output for workload bearer keys and private PEM keys before deleting it.
