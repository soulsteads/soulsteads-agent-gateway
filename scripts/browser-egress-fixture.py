#!/usr/bin/env python3
"""Prove the worker-to-proxy TCP pin using the existing restricted entrypoint.

Run on Linux with unshare, subordinate UID/GID mappings, ip, nft and setpriv.
Never run nft in the host namespace. The listeners are local stand-ins for
network destinations; this does not qualify Squid or Chromium policy.
"""

import os
from pathlib import Path
import socket
import subprocess
import sys


ENTRYPOINT = Path(__file__).resolve().with_name("restricted-network.sh")
SYSTEM_PYTHON = "/usr/bin/python3"  # Must remain readable after setpriv drops privileges.
UPLINK4 = "198.18.0.1"
UPLINK6 = "fd00:fe::1"
PROBE = """
import socket, sys

mode, host4, host6, allowed, denied, ipv6 = sys.argv[1:]
checks = [
    ('pinned TCP/IPv4', (host4, int(allowed)), True),
    ('other TCP/IPv4', (host4, int(denied)), mode == 'control'),
    ('TCP/IPv6', (host6, int(ipv6)), mode == 'control'),
]
for label, address, expected in checks:
    try:
        with socket.create_connection(address, timeout=0.6):
            connected = True
    except TimeoutError:
        connected = False
    if connected != expected:
        raise SystemExit(f'{mode}: {label} connected={connected}; expected {expected}')
"""


def run(*command):
    subprocess.run(command, check=True, timeout=10)


def run_fixture(parent_netns):
    if os.getpid() != 1 or os.readlink("/proc/self/ns/net") == parent_netns:
        raise SystemExit("Refusing to run outside the disposable PID and network namespaces")
    # Keep the uplink in a distinct namespace: the worker's INPUT drop rule
    # should not apply to new connections accepted by the uplink itself.
    hold = "import sys; print('ready', flush=True); sys.stdin.read()"
    worker = subprocess.Popen(
        ["unshare", "--net", "--", SYSTEM_PYTHON, "-I", "-B", "-c", hold],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
    )
    input_pipe, output_pipe = worker.stdin, worker.stdout
    assert input_pipe is not None and output_pipe is not None  # Both use subprocess.PIPE.
    try:
        if output_pipe.readline() != b"ready\n":
            raise SystemExit("Failed to isolate worker network")
        pin = str(worker.pid)
        worker_net = f"/proc/{pin}/ns/net"
        if os.readlink(worker_net) == os.readlink("/proc/self/ns/net"):
            raise SystemExit("Worker network matches uplink network")
        enter = ["nsenter", f"--net={worker_net}", "--"]
        run("ip", "link", "add", "uplink", "type", "veth", "peer", "name", "worker")
        run("ip", "link", "set", "worker", "netns", pin)
        run("ip", "addr", "add", f"{UPLINK4}/30", "dev", "uplink")
        run("ip", "-6", "addr", "add", f"{UPLINK6}/64", "dev", "uplink", "nodad")
        run("ip", "link", "set", "uplink", "up")
        run(*enter, "ip", "addr", "add", "198.18.0.2/30", "dev", "worker")
        run(*enter, "ip", "-6", "addr", "add", "fd00:fe::2/64", "dev", "worker", "nodad")
        run(*enter, "ip", "link", "set", "worker", "up")
        check_listeners(enter)
    finally:
        input_pipe.close()
        output_pipe.close()
        worker.wait(timeout=5)


def check_listeners(enter):
    with (socket.socket() as allowed, socket.socket() as denied,
          socket.socket(socket.AF_INET6) as ipv6):
        listeners = (allowed, denied, ipv6)
        for listener, host in zip(listeners, (UPLINK4, UPLINK4, UPLINK6), strict=True):
            listener.bind((host, 0))
            listener.listen(4)
        ports = [str(listener.getsockname()[1]) for listener in listeners]
        prefix = [SYSTEM_PYTHON, "-I", "-B", "-c", PROBE]
        run(*enter, *prefix, "control", UPLINK4, UPLINK6, *ports)
        run(*enter, "bash", str(ENTRYPOINT), "agent", f"{UPLINK4}:{ports[0]}",
            *prefix, "restricted", UPLINK4, UPLINK6, *ports)
        for listener, expected in zip(listeners, (2, 1, 1), strict=True):
            listener.setblocking(False)
            for _ in range(expected):
                conn, _ = listener.accept()
                conn.close()
            try:
                extra, _ = listener.accept()
            except BlockingIOError:
                continue
            extra.close()
            raise SystemExit("Unexpected connection reached a fixture listener")
    print("Worker egress fixture passed: pinned TCP reached its listener; other IPv4 and IPv6 received no restricted connection.")


if __name__ == "__main__":
    if len(sys.argv) == 1:
        subprocess.run([
            "unshare", "--user", "--map-root-user", "--map-users", "auto", "--map-groups", "auto",
            "--net", "--mount", "--pid", "--fork", "--kill-child", "--mount-proc", "--",
            SYSTEM_PYTHON, "-I", "-B", str(Path(__file__).resolve()), os.readlink("/proc/self/ns/net"),
        ], check=True, timeout=30)
    elif len(sys.argv) == 2:
        run_fixture(sys.argv[1])
    else:
        raise SystemExit("Run without arguments from a Linux development environment")
