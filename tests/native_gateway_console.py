"""Actual installed Gateway owner Console fixture, using its real native window.

The private disposable foreground service uses no provider, credentials from a
real account, workload invocation or OS service manager. Native controls are
scoped to the launched product PID on the disposable X11 display.
"""
import contextlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.request


def wait_for(check, description, child, timeout=30):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if child.poll() is not None:
            raise AssertionError(f"{description}: owned fixture process exited")
        result = check()
        if result:
            return result
        time.sleep(.1)
    raise AssertionError(f"Timed out waiting for {description}")


def stop_owned(child):
    if child.poll() is None:
        child.terminate()
        try:
            child.wait(10)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(5)


def private_write(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as stream:
        stream.write(data)


def get_local(origin, suffix):
    # Only fixed fixture-owned loopback addresses and GET paths are supplied.
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    with opener.open(origin + suffix, timeout=5) as response:
        return response.status, response.headers, response.read(1024 * 1024)


@contextlib.contextmanager
def service(binary, root):
    root.mkdir(mode=0o700)
    config = root / "gateway.json"
    code = root / "bootstrap-key"
    # Same inert example policy used by the existing owner fixture. No
    # workload operation or provider request is run.
    private_write(config, json.dumps({
        "routes": {"fixture-read": {"method": "GET", "url": "https://example.com/status"}},
        "agents": {"fixture-agent": ["fixture-read"]},
    }))
    private_write(code, secrets.token_hex(32) + "\n")
    env = {
        "HOME": str(root), "PATH": os.environ["PATH"], "RUST_LOG": "info",
        "NO_COLOR": "1", "GATEWAY_ADMIN_KEY_FILE": str(code),
        "GATEWAY_OPERATOR_DB": str(root / "operator.sqlite3"),
        "GATEWAY_LOCAL_REGISTRATION_DIR": str(root),
        "GATEWAY_ADMIN_BIND": "127.0.0.1:0", "GATEWAY_AGENT_BIND": "127.0.0.1:0",
    }
    log = root / "service.log"
    with log.open("w") as stream:
        child = subprocess.Popen([str(binary), str(config)], env=env, stdin=subprocess.DEVNULL,
                                 stdout=stream, stderr=stream)
        try:
            def listening():
                # Read only the fixture listener announcement; don't print output.
                text = re.sub(r"\x1b\[[0-9;]*m", "", log.read_text())
                match = re.search(r"admin=127\.0\.0\.1:(\d+)", text)
                return int(match[1]) if match else None

            port = wait_for(listening, "Gateway loopback listener", child)
            origin = f"http://127.0.0.1:{port}"
            assert 1 <= port <= 65535
            status, headers, _ = get_local(origin, "/console")
            assert status == 200 and headers["X-Soulsteads-Product"] == "gateway"
            status, _, body = get_local(origin, "/v1/auth/status")
            assert status == 200 and json.loads(body)["local_setup"] is True
            launcher = root / "open-setup.html"
            assert launcher.is_file() and launcher.stat().st_mode & 0o777 == 0o600
            yield child, port, origin, launcher
        finally:
            stop_owned(child)


def application(child, Atspi):
    desktop = Atspi.get_desktop(0)
    candidates = []
    for index in range(desktop.get_child_count()):
        node = desktop.get_child_at_index(index)
        if node and node.get_process_id() == child.pid:
            candidates.append(node)
    return candidates[0] if len(candidates) == 1 else None


def walk(node):
    yield node
    for index in range(node.get_child_count()):
        item = node.get_child_at_index(index)
        if item:
            yield from walk(item)


def control(child, Atspi, GLib, name, roles=None):
    def find():
        try:
            root = application(child, Atspi)
            if root is None:
                return None
            candidates = []
            for node in walk(root):
                role = node.get_role()
                if roles and role not in roles:
                    continue
                state = node.get_state_set()
                if not state.contains(Atspi.StateType.SHOWING):
                    continue
                actual = node.get_name()
                # WebKit sometimes exposes static text through its text
                # interface rather than an accessible name. Never read inputs.
                if actual != name and role in (Atspi.Role.LABEL, Atspi.Role.STATIC, Atspi.Role.HEADING):
                    iface = node.get_text_iface()
                    actual = iface.get_text(0, -1) if iface else actual
                if actual == name:
                    candidates.append(node)
            return candidates[0] if len(candidates) == 1 else None
        except GLib.Error:
            # A new document may replace its accessibility tree while polling.
            return None

    return wait_for(find, f"native control {name}", child)


def enter(child, Atspi, GLib, name, value):
    node = control(child, Atspi, GLib, name,
                   (Atspi.Role.ENTRY, Atspi.Role.TEXT, Atspi.Role.PASSWORD_TEXT))
    iface = node.get_editable_text_iface()
    assert iface and iface.set_text_contents(value), f"Native editable control refused {name}"


def press(child, Atspi, GLib, name):
    node = control(child, Atspi, GLib, name, (Atspi.Role.PUSH_BUTTON,))
    assert node.get_state_set().contains(Atspi.StateType.ENABLED), f"{name} disabled"
    assert node.do_action(0), f"Native action refused {name}"


def close_window(child):
    # Use the actual WM close action on the one exact owned window. This
    # disposable Xvfb display never contains a user's desktop or apps.
    def window():
        result = subprocess.run(
            ["xdotool", "search", "--onlyvisible", "--all", "--pid", str(child.pid),
             "--name", "^Soulsteads Gateway$"], text=True, capture_output=True, timeout=5)
        ids = result.stdout.split()
        return ids[0] if result.returncode == 0 and len(ids) == 1 else None

    xid = wait_for(window, "owned Gateway window", child)
    actual_pid = subprocess.check_output(["xdotool", "getwindowpid", xid], text=True, timeout=5).strip()
    assert actual_pid == str(child.pid)
    subprocess.run(["xdotool", "windowactivate", "--sync", xid], check=True, timeout=5)
    active = subprocess.check_output(["xdotool", "getactivewindow"], text=True, timeout=5).strip()
    assert active == xid
    subprocess.run(["xdotool", "key", "alt+F4"], check=True, timeout=5)
    assert child.wait(15) == 0, "Ordinary window close did not cleanly return"


@contextlib.contextmanager
def native_app(binary, env, port, log, launcher=None):
    args = [str(binary), "app", "--port", str(port)]
    if launcher is not None:
        args.extend(["--open-setup", str(launcher)])
    with log.open("w") as stream:
        child = subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL,
                                 stdout=stream, stderr=stream)
        try:
            assert Path("/proc", str(child.pid), "exe").resolve() == binary.resolve()
            yield child
        finally:
            stop_owned(child)


def qualify_console(gui, root, env):
    # The ordinary WM close action is available only inside this disposable
    # virtual display, with the same private HOME as the app.
    with (root / "window-manager.log").open("w") as log:
        manager = subprocess.Popen(["openbox", "--sm-disable"], env=env,
                                   stdout=log, stderr=log)
        try:
            qualify_console_with_wm(gui, root, env)
        finally:
            stop_owned(manager)


def qualify_console_with_wm(gui, root, env):
    import gi
    gi.require_version("Atspi", "2.0")
    from gi.repository import Atspi, GLib

    Atspi.init()
    username = "fixture-owner"
    password = "fixture-" + secrets.token_hex(24)
    log = root / "native-console.log"
    with service(gui, root / "gateway-service") as (daemon, port, origin, launcher):
        app_env = {**env, "GATEWAY_LOCAL_REGISTRATION_DIR": str(launcher.parent)}
        with native_app(gui, app_env, port, log, launcher) as app:
            control(app, Atspi, GLib, "Create the first owner account", (Atspi.Role.HEADING,))
            enter(app, Atspi, GLib, "Username", username)
            enter(app, Atspi, GLib, "Password", password)
            press(app, Atspi, GLib, "Create account")
            control(app, Atspi, GLib, username + " · owner",
                    (Atspi.Role.LABEL, Atspi.Role.STATIC, Atspi.Role.TEXT))
            assert not launcher.exists(), "Private one-use launcher was not consumed"
            close_window(app)
        assert daemon.poll() is None, "Closing the app stopped Gateway"
        status, headers, _ = get_local(origin, "/console")
        assert status == 200 and headers["X-Soulsteads-Product"] == "gateway"
        status, _, body = get_local(origin, "/v1/auth/status")
        assert status == 200 and json.loads(body)["mode"] == "login"

        with native_app(gui, app_env, port, log) as app:
            control(app, Atspi, GLib, username + " · owner",
                    (Atspi.Role.LABEL, Atspi.Role.STATIC, Atspi.Role.TEXT))
            press(app, Atspi, GLib, "Sign out")
            control(app, Atspi, GLib, "Sign in", (Atspi.Role.HEADING,))
            enter(app, Atspi, GLib, "Username", username)
            enter(app, Atspi, GLib, "Password", password)
            press(app, Atspi, GLib, "Sign in")
            control(app, Atspi, GLib, username + " · owner",
                    (Atspi.Role.LABEL, Atspi.Role.STATIC, Atspi.Role.TEXT))
            press(app, Atspi, GLib, "Sign out")
            control(app, Atspi, GLib, "Sign in", (Atspi.Role.HEADING,))
            close_window(app)
        assert daemon.poll() is None
        assert get_local(origin, "/console")[0] == 200
    print("Installed native Gateway: private owner setup, persistent sign-in, logout/login, ordinary close and live service verified.")


if __name__ == "__main__":
    # Also exercise real headless service startup and private launcher on a
    # host where the native toolkit and disposable display are unavailable.
    if len(sys.argv) != 3 or sys.argv[1] != "--service-only":
        raise SystemExit("Usage: native_gateway_console.py --service-only BINARY")
    binary = Path(sys.argv[2]).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="gateway-console-headless-") as raw:
        with service(binary, Path(raw) / "service"):
            print("Actual headless Gateway loopback Console, managed enrollment status and private launcher verified; no GUI claim.")
