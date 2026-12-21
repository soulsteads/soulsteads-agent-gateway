"""Exercise the Gateway worker against a strict Agent Computer stdio fixture."""
import errno
import http.client
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import unittest

SCRIPT = Path(__file__).with_name("agent-computer-browser-worker.py").resolve()
SPEC = importlib.util.spec_from_file_location("worker", SCRIPT)
worker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(worker)

FIXTURE = r"""
import json
import sys
mode, = sys.argv[1:2]
active = False
for line in sys.stdin:
    r = json.loads(line)
    method = r['method']
    if method == 'notifications/initialized':
        continue
    if method == 'initialize':
        result = {'serverInfo': {'name': 'agent-computer'}, 'protocolVersion': '2025-11-25'}
    else:
        assert method == 'tools/call'
        name, arguments = r['params']['name'], r['params']['arguments']
        if name == 'browser_open':
            assert arguments == {'profile': 'gateway', 'file': 'report.html'} and not active
            active = True
            value = {'open': True}
        elif name == 'browser_inspect':
            assert arguments == {} and active
            nodes = [{'role': 'heading', 'name': 'Monthly report'}]
            if mode == 'multilingual':
                nodes = [{'role': 'paragraph', 'name': '𠮷' * 200}] * 90
            value = {'page': {'title': 'Fixture', 'url': 'file:///workspace/' +
                              ('other.html' if mode == 'wrong-page' else 'report.html')},
                     'nodes': nodes}
        elif name == 'browser_close':
            assert arguments == {} and active
            active = False
            value = {'closed': True}
        else:
            raise AssertionError(name)
        result = {'content': [{'type': 'text', 'text': json.dumps(value, ensure_ascii=False)}]}
    print(json.dumps({'jsonrpc': '2.0', 'id': r['id'], 'result': result}, ensure_ascii=False), flush=True)
"""


class TestBridge(unittest.TestCase):
    def computer(self, mode="valid"):
        proc = worker.Computer([sys.executable, "-u", "-c", FIXTURE, mode], "report.html")
        self.addCleanup(proc.stop)
        return proc

    def test_fixed_page_lifecycle(self):
        pc = self.computer()
        with self.assertRaises(worker.Rejected):
            pc.control("snapshot")
        expected = {"text": "Fixture\nMonthly report", "refs": []}
        self.assertEqual(pc.control("open"), expected)
        for op in ("open", "click", "type", "browser_navigate", "guest_run"):
            with self.assertRaises(worker.Rejected):
                pc.control(op)
        self.assertEqual(pc.control("snapshot"), expected)
        self.assertEqual(pc.control("close"), {"closed": True})
        self.assertEqual(pc.control("open"), expected)

    def test_multilingual_report_is_truncated_after_stdio_decode(self):
        pc = self.computer("multilingual")
        snapshot = pc.control("open")
        full_text = "Fixture\n" + "\n".join(["𠮷" * 200] * 90)
        expected = full_text.encode("utf-8")[:12 * 1024].decode("utf-8", "ignore")
        self.assertEqual(snapshot, {"text": expected, "refs": []})
        self.assertEqual(pc.control("snapshot"), snapshot)
        self.assertEqual(pc.control("close"), {"closed": True})

    def test_wrong_page_stops_worker_session(self):
        pc = self.computer("wrong-page")
        for op in ("open", "snapshot", "open"):
            with self.assertRaises(worker.Rejected):
                pc.control(op)
        self.assertIsNone(pc.proc)

    def test_unicode_and_json_size(self):
        payload = worker.summarize({
            "page": {"title": "界" * 200, "url": "file:///workspace/report.html"},
            "nodes": [{"role": "heading", "name": '"\\界\x00' * 200}] * 90,
        }, "report.html")
        self.assertLessEqual(len(payload["text"].encode()), worker.MAX_TEXT)
        self.assertLess(len(json.dumps(payload, ensure_ascii=False).encode()), 32 * 1024)

    def test_unix_http_denies_retargeting_and_interaction(self):
        try:
            probe = socket.socket(socket.AF_UNIX)
        except OSError as exc:
            if exc.errno in (errno.EPERM, errno.EAFNOSUPPORT):
                self.skipTest("Unix sockets unavailable in this environment")
            raise
        probe.close()

        class Connection(http.client.HTTPConnection):
            def connect(self):
                self.sock = socket.socket(socket.AF_UNIX)
                self.sock.settimeout(3)
                self.sock.connect(address)

        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            address = str(root / "worker.sock")
            binary = root / "fixture"
            binary.write_text("#!" + sys.executable + "\nmode = 'valid'\n" + FIXTURE.replace(
                "mode, = sys.argv[1:2]",
                'assert sys.argv[1:] == ["mcp", "fixture", "--allow-browser"]',
            ))
            binary.chmod(0o700)
            args = [sys.executable, str(SCRIPT), "--socket", address,
                    "--computer", str(binary), "--workspace", "fixture", "--page", "report.html"]
            with subprocess.Popen(args, stderr=subprocess.PIPE) as child:
                try:
                    deadline = time.monotonic() + 3
                    while not os.path.exists(address):
                        self.assertIsNone(child.poll())
                        self.assertLess(time.monotonic(), deadline)
                        time.sleep(0.02)

                    def post(body):
                        conn = Connection("localhost")
                        try:
                            conn.request("POST", "/v1/control", json.dumps(body),
                                         {"Content-Type": "application/json"})
                            response = conn.getresponse()
                            return response.status, response.read()
                        finally:
                            conn.close()

                    self.assertEqual(post({"op": "open", "file": "other.html"})[0], 403)
                    status, data = post({"op": "open"})
                    self.assertEqual(status, 200)
                    self.assertIn("Monthly report", json.loads(data)["text"])
                    self.assertEqual(post({"op": "click", "ref": "any"})[0], 403)
                    self.assertEqual(post({"op": "snapshot"})[0], 200)
                    self.assertEqual(post({"op": "close"}), (200, b'{"closed": true}'))
                finally:
                    child.terminate()
                    child.wait(timeout=5)
            self.assertFalse(os.path.exists(address))


if __name__ == "__main__":
    unittest.main()
