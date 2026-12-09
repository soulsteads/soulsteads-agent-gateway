#!/usr/bin/env python3
"""Qualify the audit receiver through a disposable localhost OpenSSH daemon."""

import getpass
import importlib.util
import shlex
import socket
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

EXPORTER = Path(__file__).with_name("audit-export.py").resolve()
spec = importlib.util.spec_from_file_location("audit_export", EXPORTER)
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)
STREAM = "disposable-ssh"


@contextmanager
def ssh_daemon(directory, host_key, port):
    config = directory / "sshd.conf"
    configuration = {
        "Port": port, "ListenAddress": "127.0.0.1", "HostKey": host_key,
        "PidFile": directory / "sshd.pid", "AuthorizedKeysFile": directory / "authorized_keys",
        "PasswordAuthentication": "no", "KbdInteractiveAuthentication": "no",
        "PubkeyAuthentication": "yes", "UsePAM": "yes", "AllowUsers": getpass.getuser(),
    }
    config.write_text("".join(f"{name} {value}\n" for name, value in configuration.items()))
    with tempfile.TemporaryFile() as log:
        server = subprocess.Popen(["/usr/sbin/sshd", "-D", "-e", "-f", str(config)], stderr=log)
        try:
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline and server.poll() is None:
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                        break
                except OSError:
                    time.sleep(0.05)
            else:
                log.seek(0)
                raise RuntimeError(log.read(4096).decode(errors="replace"))
            yield
        finally:
            if server.poll() is None:
                server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()


def drill(directory):
    for name in ("sender", "first-host", "second-host"):
        subprocess.run(["/usr/bin/ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(directory / name)],
                       check=True, capture_output=True, timeout=10)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    receive = shlex.join([str(EXPORTER), "receive", "--stream", STREAM, "--archive", str(directory / "archive")])
    authorized = directory / "authorized_keys"
    authorized.touch(mode=0o600)
    authorized.write_text(f'restrict,command="{receive}" ' + (directory / "sender.pub").read_text())
    known_hosts = directory / "known_hosts"
    known_hosts.write_text(f"[127.0.0.1]:{port} " + (directory / "first-host.pub").read_text())
    sender = SimpleNamespace(stream=STREAM, test_receiver=None, known_hosts=str(known_hosts),
                             identity_file=str(directory / "sender"), ssh_port=port,
                             receiver=f"{getpass.getuser()}@127.0.0.1")
    event = {"id": 1, "timestamp": 1, "actor": "fixture", "action": "GET fixture",
             "resource": "", "status": 200, "request_id": "synthetic", "version": None}
    with ssh_daemon(directory, directory / "first-host", port):
        expected = (1, audit.sha(event))
        assert audit.send_batch(sender, 0, audit.ZERO, [event]) == expected
        assert audit.send_batch(sender, 0, audit.ZERO, [event]) == expected
    with ssh_daemon(directory, directory / "second-host", port):
        try:
            audit.send_batch(sender, 1, audit.sha(event), [])
        except audit.Failure:
            pass
        else:
            raise AssertionError("changed host key unexpectedly accepted")


if __name__ == "__main__":
    # OpenSSH checks ownership and permissions of the authorized_keys ancestors.
    with tempfile.TemporaryDirectory(prefix=".gateway-audit-ssh-", dir=Path.home()) as area:
        drill(Path(area))
    print("disposable audit SSH append, overlap and changed-host-key rejection passed")
