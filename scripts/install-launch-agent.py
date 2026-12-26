#!/usr/bin/env python3
"""Prepare a private, loopback-only Gateway LaunchAgent on macOS."""

import argparse
import os
from pathlib import Path
import plistlib
import secrets
import stat
import sys
import tempfile

LABEL = "org.soulsteads.agent-gateway"


def private_directory(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError(f"expected an owner-private directory at {path}")


def publish(path, content, *, reuse=False):
    """Publish a complete file exclusively. Preserve existing private config."""
    with tempfile.NamedTemporaryFile(dir=path.parent) as stage:
        stage.write(content)
        stage.flush()
        os.fsync(stage.fileno())
        try:
            os.link(stage.name, path)
        except FileExistsError:
            if not reuse:
                raise
            info = path.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                    or info.st_uid != os.geteuid() or info.st_mode & 0o077):
                raise ValueError(f"expected an owner-private regular file at {path}") from None


def install(binary, home, admin_port=8081, agent_port=8080):
    binary = binary.resolve(strict=True)
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise ValueError("gateway binary must be executable")
    if not 1 <= min(admin_port, agent_port) <= max(admin_port, agent_port) <= 65535 or admin_port == agent_port:
        raise ValueError("choose two distinct TCP ports between 1 and 65535")
    home = home.resolve(strict=True)
    suite = home / ".soulsteads"
    state = suite / "gateway"
    unit_dir = home / "Library/LaunchAgents"
    unit = unit_dir / f"{LABEL}.plist"
    if unit.exists() or unit.is_symlink():
        raise FileExistsError(f"refusing to replace {unit}")
    config = state / "gateway.json"
    bootstrap = state / "bootstrap-key"
    socket = state / "admin.sock"
    if len(os.fsencode(socket)) >= 104:
        raise ValueError("the macOS home path is too long for the admin socket")
    private_directory(suite)
    private_directory(state)
    unit_dir.mkdir(parents=True, exist_ok=True)
    info = unit_dir.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise ValueError(f"expected an owner-controlled LaunchAgents directory at {unit_dir}")
    try:
        info = config.lstat()
    except FileNotFoundError:
        raise ValueError(f"save your Gateway policy at {config} before preparing the LaunchAgent") from None
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or info.st_uid != os.geteuid() or info.st_mode & 0o077):
        raise ValueError(f"expected an owner-private regular policy file at {config}")
    publish(bootstrap, (secrets.token_hex(32) + "\n").encode(), reuse=True)
    publish(unit, plistlib.dumps({
        "Label": LABEL,
        "ProgramArguments": [str(binary), str(config)],
        "WorkingDirectory": str(state),
        "EnvironmentVariables": {
            "GATEWAY_ADMIN_KEY_FILE": str(bootstrap),
            "GATEWAY_OPERATOR_DB": str(state / "operator.sqlite3"),
            "GATEWAY_ADMIN_SOCKET": str(socket),
            "GATEWAY_ADMIN_BIND": f"127.0.0.1:{admin_port}",
            "GATEWAY_AGENT_BIND": f"127.0.0.1:{agent_port}",
            "GATEWAY_PRODUCTION": "0",
        },
        "Umask": 0o077,
        "RunAtLoad": True,
        "KeepAlive": {"SuccessfulExit": False},
    }))
    return unit


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help="path to the installed Gateway executable")
    parser.add_argument("--admin-port", type=int, default=8081)
    parser.add_argument("--agent-port", type=int, default=8080)
    args = parser.parse_args()
    if sys.platform != "darwin" or os.geteuid() == 0:
        parser.error("run as the intended unprivileged user on macOS")
    try:
        unit = install(args.binary, Path.home(), args.admin_port, args.agent_port)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"{exc}\n")
    print(f"Installed {unit}. Load it with launchctl from your macOS session.")


if __name__ == "__main__":
    main()
