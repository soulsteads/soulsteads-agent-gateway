"""Verify strict release collection without rebuilding Gateway."""
from contextlib import chdir
import importlib.util
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/collect-native-release.py"
spec = importlib.util.spec_from_file_location("collector", SCRIPT)
collector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collector)


class NativeReleaseTest(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name)
        self.matrix = self.root / "matrix"
        self.matrix.mkdir()
        self.output = self.root / "output"
        self.common = {
            "revision": "a" * 40,
            "tree": "b" * 40,
            "cargo_lock_sha256": "c" * 64,
            "event": "pull_request",
            "ref": "refs/pull/10/merge",
            "run_id": "10",
            "run_attempt": "2",
            "version": "0.2.0",
            "source": {"base_sha": "d" * 40, "head_sha": "e" * 40},
            "eligible_for_staging": False,
        }
        for platform, values in collector.MATRIX.items():
            directory = self.artifact(platform)
            directory.mkdir()
            names = collector.package_names(platform, self.common["version"])
            binary = self.fake_binary(platform)
            self.archive(directory / names[0], platform, binary)
            if values[4] is not None:
                self.debian(directory / names[1], values[4], binary)
            for name in names:
                self.sidecar(directory / name)
            collector.write_json(directory / "provenance.json", collector.platform_receipt(self.common, platform))

    def artifact(self, platform):
        return self.matrix / ("gateway-native-2-" + platform)

    def file(self, platform, index=0):
        return self.artifact(platform) / collector.package_names(platform, "0.2.0")[index]

    def fake_binary(self, platform):
        header = bytearray(64)
        if platform.startswith("linux-"):
            header[:7] = b"\x7fELF\x02\x01\x01"
            struct.pack_into("<H", header, 18, 62 if platform == "linux-x86_64" else 183)
        else:
            header[:4] = b"\xcf\xfa\xed\xfe"
            struct.pack_into("<I", header, 4, 0x01000007 if platform == "macos-x86_64" else 0x0100000C)
        return bytes(header)

    def archive(self, path, platform, binary, extra=None):
        with tarfile.open(path, "w:gz") as archive:
            files = {name: name.encode() for name in collector.NOTICE_FILES}
            files[collector.NAME] = binary
            if extra:
                files[extra] = b"fixture"
            for name, data in files.items():
                item = tarfile.TarInfo(f"{collector.NAME}-{platform}/{name}")
                item.mode = 0o755 if name == collector.NAME else 0o644
                item.size = len(data)
                archive.addfile(item, io.BytesIO(data))

    def debian(self, path, architecture, binary):
        with tempfile.TemporaryDirectory(dir=self.root) as folder:
            stage = Path(folder)
            (stage / "DEBIAN").mkdir()
            (stage / "DEBIAN").chmod(0o755)
            (stage / "DEBIAN/control").write_text(
                f"Package: {collector.NAME}\nVersion: 0.2.0-1\nArchitecture: {architecture}\n"
                "Maintainer: Fixture <forge@example.invalid>\nDepends: libc6 (>= 2.39)\nDescription: package fixture\n"
            )
            executable = stage / "usr/bin" / collector.NAME
            executable.parent.mkdir(parents=True)
            executable.write_bytes(binary)
            executable.chmod(0o755)
            docs = stage / "usr/share/doc" / collector.NAME
            for name in collector.NOTICE_FILES - {"README.md"}:
                path_in_package = docs / ("copyright" if name == "LICENSE" else name)
                path_in_package.parent.mkdir(parents=True, exist_ok=True)
                path_in_package.write_text(name)
            subprocess.run(["dpkg-deb", "--root-owner-group", "--build", stage, path], check=True, stdout=subprocess.DEVNULL)

    def sidecar(self, path):
        path.with_name(path.name + ".sha256").write_text(f"{collector.sha256(path)}  {path.name}\n")

    def rejected(self, reason):
        with self.assertRaisesRegex(ValueError, reason):
            collector.collect(self.matrix, self.output, self.common)
        self.assertFalse(self.output.exists())

    def test_exact_six_files_and_manifest(self):
        result = collector.collect(self.matrix, self.output, self.common)
        self.assertFalse(result["eligible_for_staging"])
        self.assertEqual(result["platforms"]["linux-aarch64"]["glibc"], "2.39")
        self.assertEqual(len(list(self.output.iterdir())), 8)
        subprocess.run(["sha256sum", "-c", "--strict", "SHA256SUMS"], cwd=self.output, check=True, stdout=subprocess.DEVNULL)

    def test_missing_artifact(self):
        self.artifact("macos-arm64").rename(self.root / "missing")
        self.rejected("missing")

    def test_unexpected_artifact(self):
        (self.matrix / "unexpected-platform").mkdir()
        self.rejected("unexpected")

    def test_misnamed_package(self):
        path = self.file("macos-arm64")
        path.rename(path.with_name("wrong-name.tar.gz"))
        self.rejected("missing")

    def test_unexpected_package_file(self):
        (self.artifact("macos-arm64") / "unrequested").write_text("fixture")
        self.rejected("unexpected")

    def test_unexpected_package_contents(self):
        path = self.file("macos-arm64")
        self.archive(path, "macos-arm64", self.fake_binary("macos-arm64"), extra="../unexpected")
        self.sidecar(path)
        self.rejected("Unexpected archive path")

    def test_checksum_mismatch(self):
        path = self.file("macos-arm64")
        with path.open("ab") as stream:
            stream.write(b"changed")
        self.rejected("Invalid checksum")

    def test_provenance_mismatch(self):
        platform = "macos-arm64"
        record = collector.platform_receipt(self.common, platform) | {"run_attempt": "1"}
        collector.write_json(self.artifact(platform) / "provenance.json", record)
        self.rejected("Build provenance mismatch")

    def test_architecture_mismatch(self):
        path = self.file("macos-arm64")
        self.archive(path, "macos-arm64", self.fake_binary("macos-x86_64"))
        self.sidecar(path)
        self.rejected("Incorrect Mach-O machine")

    def test_debian_differs_from_archive(self):
        path = self.file("linux-aarch64", 1)
        self.debian(path, "arm64", self.fake_binary("linux-aarch64") + b"changed")
        self.sidecar(path)
        self.rejected("Debian payload differs")


class WorkflowIdentityTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.revision, self.tree, self.base, self.head = (letter * 40 for letter in "abcd")
        (self.directory / "Cargo.toml").write_text('[package]\nversion = "0.2.0"\n')
        (self.directory / "Cargo.lock").write_text("fixture")
        event = self.directory / "event.json"
        event.write_text(json.dumps({
            "pull_request": {"base": {"ref": "main", "sha": self.base}, "head": {"sha": self.head}}
        }))
        self.environment = {
            "GITHUB_SHA": self.revision,
            "GITHUB_RUN_ID": "20",
            "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_EVENT_PATH": str(event),
        }
        self.git = {
            ("rev-parse", "HEAD"): self.revision,
            ("rev-parse", "HEAD^{tree}"): self.tree,
            ("cat-file", "commit", "HEAD"): f"tree {self.tree}\nparent {self.base}\nparent {self.head}\n\nfixture",
        }

    def read_context(self, event, ref, expected=""):
        environment = self.environment | {
            "GITHUB_EVENT_NAME": event,
            "GITHUB_REF": ref,
            "EXPECTED_MAIN_SHA": expected,
        }
        with (
            chdir(self.directory),
            mock.patch.dict(os.environ, environment, clear=True),
            mock.patch.object(collector, "git", side_effect=lambda *args: self.git[args]),
        ):
            return collector.context()

    def test_exact_manual_main_only_is_stage_eligible(self):
        context = self.read_context("workflow_dispatch", "refs/heads/main", self.revision)
        self.assertTrue(context["eligible_for_staging"])
        self.assertEqual(context["source"], {"expected_main_sha": self.revision})
        for ref, sha in [
            ("refs/tags/v0.2.0", self.revision),
            ("refs/heads/preparation", self.revision),
            ("refs/heads/main", self.base),
            ("refs/heads/main", ""),
        ]:
            with self.subTest(ref=ref, sha=sha), self.assertRaisesRegex(ValueError, "exact expected main"):
                self.read_context("workflow_dispatch", ref, sha)

    def test_pr_merge_parents_and_checkout(self):
        context = self.read_context("pull_request", "refs/pull/10/merge")
        self.assertFalse(context["eligible_for_staging"])
        self.assertEqual(context["source"], {"base_sha": self.base, "head_sha": self.head})
        self.git[("cat-file", "commit", "HEAD")] = f"parent {self.head}\nparent {self.base}\n\nfixture"
        with self.assertRaisesRegex(ValueError, "merge preview"):
            self.read_context("pull_request", "refs/pull/10/merge")
        self.environment["GITHUB_SHA"] = self.head
        with self.assertRaisesRegex(ValueError, "Checkout differs"):
            self.read_context("pull_request", "refs/pull/10/merge")


    def test_depth_one_merge_keeps_raw_parent_order(self):
        directory = self.directory / "shallow.git"
        subprocess.run(["git", "init", "--bare", "--quiet", directory], check=True)
        environment = self.environment | {
            "GIT_DIR": str(directory),
            "GITHUB_EVENT_NAME": "pull_request",
            "GITHUB_REF": "refs/pull/10/merge",
        }
        with chdir(self.directory), mock.patch.dict(os.environ, environment, clear=True):
            tree = subprocess.check_output(
                ["git", "hash-object", "-w", "-t", "tree", "--stdin"], input="", text=True,
            ).strip()
            commit = f"tree {tree}\nparent {self.base}\nparent {self.head}\n"
            commit += "author Fixture <fixture@example.invalid> 1780000000 +0000\n"
            commit += "committer Fixture <fixture@example.invalid> 1780000000 +0000\n"
            # A commit message is not part of its parent headers.
            commit += f"\nparent {'f' * 40}\n"
            revision = subprocess.check_output(
                ["git", "hash-object", "-w", "-t", "commit", "--stdin"], input=commit, text=True,
            ).strip()
            (directory / "HEAD").write_text(revision + "\n")
            (directory / "shallow").write_text(revision + "\n")
            self.assertEqual(collector.git("rev-parse", "--is-shallow-repository"), "true")
            self.assertEqual(collector.git("show", "-s", "--format=%P", "HEAD"), "")
            self.assertNotEqual(subprocess.run(
                ["git", "cat-file", "-e", self.head], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            ).returncode, 0)
            os.environ["GITHUB_SHA"] = revision
            context = collector.context()
            self.assertEqual(context["source"], {"base_sha": self.base, "head_sha": self.head})
            self.assertEqual(context["tree"], tree)
            event = Path(os.environ["GITHUB_EVENT_PATH"])
            event.write_text(json.dumps({
                "pull_request": {"base": {"ref": "main", "sha": self.head}, "head": {"sha": self.base}}
            }))
            with self.assertRaisesRegex(ValueError, "merge preview"):
                collector.context()
            os.environ["GITHUB_SHA"] = self.base
            with self.assertRaisesRegex(ValueError, "Checkout differs"):
                collector.context()


if __name__ == "__main__":
    unittest.main()
