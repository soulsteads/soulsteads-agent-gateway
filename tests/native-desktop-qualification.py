"""Exercise the same installed Gateway executable against a disposable local page."""
import contextlib
import http.server
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import parse_qs, urlsplit
from native_gateway_console import qualify_console

PAGE = b"""<!doctype html><title>Gateway native qualification</title>
<h1>Gateway native qualification</h1><script>
fetch('/record?' + new URLSearchParams({
  desktop: navigator.userAgent.match(/ SoulsteadsDesktop\\/([a-z]+)$/)?.[1] || 'none',
  bridge: !!window.__TAURI_INTERNALS__ || !!window.__TAURI__ ||
    !!(window.webkit && window.webkit.messageHandlers.ipc)
}));
</script>"""

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        p = urlsplit(self.path)
        self.server.records.append((p.path, parse_qs(p.query)))
        body = b"" if p.path == "/record" else PAGE
        self.send_response(200)
        self.send_header("X-Soulsteads-Product", self.server.product)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

@contextlib.contextmanager
def server(product):
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    httpd.product = product
    httpd.records = []
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield httpd
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join()

@contextlib.contextmanager
def app(binary, env, port, log_path):
    # Direct actual product app command. Never name a second desktop executable.
    with log_path.open("w") as log:
        child = subprocess.Popen([str(binary), "app", "--port", str(port)],
                                 env=env, stdout=log, stderr=log)
        try:
            yield child
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()

def await_record(fixture, predicate, child, log, timeout=30):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if child.poll() is not None:
            raise AssertionError(f"Gateway app exited: {log.read_text()[-2000:]}")
        for row in list(fixture.records):
            if predicate(row):
                return row
        time.sleep(.1)
    raise AssertionError(f"No expected synthetic native response: {log.read_text()[-2000:]}")

def memory_kib(pid):
    """Measure this process and discovered descendants, marking unknown coverage."""
    def identity(process):
        try:
            fields = Path("/proc", str(process), "stat").read_text().rsplit(")", 1)[1].split()
            return fields[19]  # starttime, stable for this process lifetime
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            return None

    pids = {pid: identity(pid)}
    queue = [pid]
    incomplete_tree = False
    while queue:
        parent = queue.pop()
        if pids[parent] is None or identity(parent) != pids[parent]:
            incomplete_tree = True
            continue
        try:
            paths = list(Path("/proc", str(parent), "task").glob("*/children"))
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            incomplete_tree = True
            continue
        if not paths:
            incomplete_tree = True
        for task_children in paths:
            try:
                children = [int(p) for p in task_children.read_text().split()]
            except (FileNotFoundError, ProcessLookupError, PermissionError):
                incomplete_tree = True
                continue
            for child in children:
                if child not in pids:
                    pids[child] = identity(child)
                    queue.append(child)
    result = {"Rss": 0, "Pss": 0}
    measured = 0
    for process, expected in pids.items():
        if expected is None or identity(process) != expected:
            continue
        try:
            sample = {}
            for line in Path("/proc", str(process), "smaps_rollup").read_text().splitlines():
                key, _, rest = line.partition(":")
                if key in result:
                    sample[key] = int(rest.split()[0])
            if set(sample) == set(result) and identity(process) == expected:
                for key, value in sample.items():
                    result[key] += value
                measured += 1
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            pass
    return result, measured, len(pids), incomplete_tree

def qualify(headless, gui):
    with tempfile.TemporaryDirectory(prefix="gateway-native-desktop-") as tmp:
        root = Path(tmp)
        allowed_env = ("PATH", "LANG", "LC_ALL", "DISPLAY", "XAUTHORITY",
                       "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR")
        env = {name: os.environ[name] for name in allowed_env if name in os.environ}
        env["GDK_BACKEND"] = "x11"
        for name in ("HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME"):
            path = root / name.lower()
            path.mkdir(mode=0o700)
            env[name] = str(path)
        for binary in (headless, gui):
            assert binary.name == "soulsteads-agent-gateway"
        assert sorted(p.name for p in gui.parent.iterdir()) == [gui.name]
        assert subprocess.check_output([str(headless), "--version"], env=env) == subprocess.check_output([str(gui), "--version"], env=env)
        marker = root / "unexpected-helper"
        helper = headless.parent / "soulsteads-gateway-desktop"
        helper.write_text(f"#!/bin/sh\ntouch '{marker}'\n")
        helper.chmod(0o700)
        try:
            result = subprocess.run([str(headless), "app", "--port", "9876"], env=env,
                                    check=True, text=True, capture_output=True, timeout=10)
            assert "http://127.0.0.1:9876/console" in result.stdout
            assert "when Gateway console is running" in result.stdout
            assert not marker.exists()
        finally:
            helper.unlink()
        log = root / "app.log"
        with server("gateway") as fixture, app(gui, env, fixture.server_port, log) as child:
            assert Path("/proc", str(child.pid), "exe").resolve() == gui.resolve()
            _, query = await_record(fixture, lambda row: row[0] == "/record", child, log)
            assert query == {"desktop": ["gateway"], "bridge": ["false"]}, query
            time.sleep(3)
            assert child.poll() is None
            memory, measured, total, incomplete_tree = memory_kib(child.pid)
            if measured:
                print(f"Native idle RSS {memory['Rss']} KiB, PSS {memory['Pss']} KiB from {measured}/{total} discovered owned processes; {total-measured} unknown.")
            else:
                print(f"Native idle memory unknown for {total} discovered owned processes.")
            if incomplete_tree:
                print("Process-tree enumeration was incomplete; total footprint is unknown.")
        # Wrong identified product must not execute the page's script.
        with server("messaging") as fixture, app(gui, env, fixture.server_port, log) as child:
            await_record(fixture, lambda row: row[0] == "/console", child, log)
            time.sleep(2)
            assert child.poll() is None
            assert not any(row[0] == "/record" for row in fixture.records)
        print("Both same-name variants verified: headless browser guidance, native document in actual WebKit, wrong-product refusal.")
        # Existing synthetic renderer tests complement this actual service and
        # native owner journey; do not claim the synthetic page is Gateway.
        qualify_console(gui, root, env)

if __name__ == "__main__":
    qualify(*(Path(p).resolve(strict=True) for p in sys.argv[1:]))
