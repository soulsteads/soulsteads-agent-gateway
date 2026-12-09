"""Invoke only the generated client operation exposed to the Pi test."""
import json
import os
import ssl
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

origin = os.environ["GATEWAY_URL"]
context = ssl.create_default_context(cafile=os.environ["GATEWAY_TLS_CA"])
context.load_cert_chain(os.environ["GATEWAY_TLS_CERT"], os.environ["GATEWAY_TLS_KEY"])
http = urllib.request.build_opener(
    urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context)
)
issue = urllib.request.Request(
    origin + "/v1/workload/keys",
    b'{"routes":["rust-repo"],"ttl_seconds":120}',
    {"Content-Type": "application/json"},
)
with http.open(issue, timeout=10) as response:
    key = json.load(response)["key"]
download = urllib.request.Request(
    origin + "/v1/client.py", headers={"Authorization": "Bearer " + key}
)
with tempfile.TemporaryDirectory() as tmp:
    client = Path(tmp, "client.py")
    with http.open(download, timeout=10) as response:
        data = response.read(65537)
        if len(data) > 65536:
            raise SystemExit("Generated client exceeded size limit")
        client.write_bytes(data)
    result = subprocess.run(
        [sys.executable, "-I", str(client), "rust-repo"],
        env=dict(os.environ, GATEWAY_WORKLOAD_KEY=key),
        capture_output=True, check=True, timeout=20,
    )
    name = json.loads(result.stdout)["full_name"]
    if name != "rust-lang/rust":
        raise SystemExit("Unexpected live repository")
    print(name)
