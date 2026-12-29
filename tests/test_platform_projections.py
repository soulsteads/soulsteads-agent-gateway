"""Product acceptance for approved shared build-only projections."""
import hashlib
import json
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = runpy.run_path(str(ROOT / "scripts/package-deb.py"))


class SharedProjections(unittest.TestCase):
    def test_fresh_checkout_verifier_covers_the_exact_packaged_components(self):
        source = (ROOT / "scripts/verify-platform-source.sh").read_text()
        bundle = ROOT / "vendor/soulsteads-platform"
        raw = (bundle / "components.json").read_bytes()
        manifest = json.loads(raw)
        self.assertCountEqual(re.findall(r"--component (\S+)", source), manifest["components"])
        self.assertEqual(
            re.search(r"(?m)^PLATFORM_COMMIT=([0-9a-f]{40})$", source)[1],
            manifest["source_commit"],
        )
        self.assertEqual(
            re.search(r"(?m)^PLATFORM_MANIFEST_SHA256=([0-9a-f]{64})$", source)[1],
            hashlib.sha256(raw).hexdigest(),
        )
        for component in manifest["components"].values():
            name = component["file"]
            self.assertEqual(Path(name).name, name)
            data = (bundle / name).read_bytes()
            self.assertEqual(len(data), component["bytes"])
            self.assertEqual(hashlib.sha256(data).hexdigest(), component["sha256"])

    def elf(self, text):
        with patch("subprocess.check_output", return_value=text) as readelf:
            result = PACKAGE["elf_dependencies"]("synthetic-binary")
            self.assertEqual(readelf.call_args.args, (["readelf", "-WhdV", "synthetic-binary"],))
            self.assertEqual(readelf.call_args.kwargs["env"]["LC_ALL"], "C")
            return result

    def test_consolidated_legal_files_against_pinned_source(self):
        verify = runpy.run_path(str(ROOT / "scripts/verify-platform-legal.py"))["verify"]
        verify(ROOT)
        with tempfile.TemporaryDirectory(prefix="gateway-legal-fixture-") as directory:
            root = Path(directory)
            (root / "platform").mkdir()
            (root / "vendor").mkdir()
            for name in ("LICENSE", "NOTICE", "platform/LICENSE", "platform/NOTICE"):
                shutil.copyfile(ROOT / name, root / name)
            verify(root)
            for name, bad_bytes in (
                ("LICENSE", b"edited terms"),
                ("platform/LICENSE", b"different terms"),
                ("LICENSE", (root / "LICENSE").read_bytes() + b"altered tail"),
                ("NOTICE", b"missing attribution"),
                ("NOTICE", (root / "NOTICE").read_bytes() + (root / "platform/NOTICE").read_bytes()),
            ):
                path = root / name
                original = path.read_bytes()
                path.write_bytes(bad_bytes)
                with self.assertRaises(ValueError):
                    verify(root)
                path.write_bytes(original)
            (root / "vendor/soulsteads-platform.LICENSE").write_bytes(b"redundant")
            with self.assertRaisesRegex(ValueError, "redundant"):
                verify(root)

    def test_gateway_architecture_and_package_policy_stays_local(self):
        text = """  Machine: Advanced Micro Devices X86-64
 (NEEDED) Shared library: [libc.so.6]
 (NEEDED) Shared library: [libssl.so.3]
 (NEEDED) Shared library: [libcrypto.so.3]
 Name: GLIBC_2.2.5
 Name: GLIBC_2.9
 Name: GLIBC_ABI_DT_RELR
 Name: OPENSSL_3.0.0
"""
        self.assertEqual(self.elf(text), (
            "amd64", "ca-certificates, libc6 (>= 2.36), libssl3t64 (>= 3.0.0)"))
        self.assertEqual(self.elf(text.replace("Advanced Micro Devices X86-64", "AArch64"))[0], "arm64")
        with self.assertRaisesRegex(SystemExit, "Expected an amd64 or arm64"):
            self.elf(text.replace("Advanced Micro Devices X86-64", "Other"))
        with self.assertRaisesRegex(SystemExit, "Unknown ELF dependencies: libsynthetic.so"):
            self.elf(text + " (NEEDED) Shared library: [libsynthetic.so]")
        with self.assertRaisesRegex(SystemExit, "readelf text exceeded approved limit"):
            self.elf(text + "x" * PACKAGE["READELF_TEXT_LIMIT"])

    def test_pinned_objc2_notices_and_negative_controls(self):
        # Offline fixture for the two exact published registry packages. Native
        # package CI obtains real Cargo metadata; this pins failure behavior.
        collect = runpy.run_path(str(ROOT / "scripts/cargo-release-notices.py"))["collect"]
        revision = "7b1abfd750a2cacaea71d6a56ecfb83cb7de560b"
        notice_sha = "7f976f7e9cb2d87df7230606feb932c3f21ac0e664045a775b600046ff850c54"
        registry = "registry+https://github.com/rust-lang/crates.io-index"
        for crate, checksum in (
            ("objc2-core-foundation", "2a180dd8642fa45cdb7dd721cd4c11b1cadd4929ce112ebd8b9f5803cc79d536"),
            ("objc2-system-configuration", "7216bd11cbda54ccabcab84d523dc93b858ec75ecfb3a7d89513fa22464da396"),
        ):
            with self.subTest(crate=crate), tempfile.TemporaryDirectory(prefix="gateway-objc2-notice-") as directory:
                root = Path(directory)
                name = f"{crate}-0.3.2"
                source = root / "registry" / name
                source.mkdir(parents=True)
                manifest = source / "Cargo.toml"
                manifest.touch()
                vcs = source / ".cargo_vcs_info.json"
                vcs.write_text(json.dumps({"git": {"sha1": revision}, "path_in_vcs": f"framework-crates/{crate}"}))
                lock = root / "Cargo.lock"
                lock.write_text(f'[[package]]\nname="{crate}"\nversion="0.3.2"\nsource="{registry}"\nchecksum="{checksum}"\n')
                supplemental = root / "supplemental"
                supplemental.mkdir()
                notices = supplemental / name
                shutil.copytree(ROOT / "third_party/cargo-notices" / name, notices)
                package = {"name": crate, "version": "0.3.2", "id": name,
                           "manifest_path": str(manifest), "license_file": None,
                           "license": "Zlib OR Apache-2.0 OR MIT", "source": registry,
                           "repository": "https://github.com/madsmtm/objc2"}
                metadata = {"workspace_root": str(root), "packages": [package],
                            "resolve": {"root": "root", "nodes": [
                                {"id": "root", "deps": [{"pkg": name, "dep_kinds": [{"kind": None}]}]},
                                {"id": name, "deps": []}]}}
                origin, notice = notices / "ORIGIN.txt", notices / "LICENSE.md"
                output = root / "good"
                collect(metadata, "aarch64-apple-darwin", supplemental, output)
                self.assertEqual((output / name / "LICENSE.md").read_bytes(), notice.read_bytes())
                self.assertEqual(hashlib.sha256(notice.read_bytes()).hexdigest(), notice_sha)
                self.assertIn(b"Apple SDKs", notice.read_bytes())
                self.assertIn(b"unclear whether distributing derived works", notice.read_bytes())
                self.assertEqual((output / name / "ORIGIN.txt").read_bytes(), origin.read_bytes())
                self.assertIn(name, (output / "INDEX.txt").read_text())
                for file, bad, reason in (
                    (notice, None, "Missing or altered pinned upstream license"),
                    (notice, notice.read_bytes() + b"altered", "Missing or altered pinned upstream license"),
                    (origin, None, "Missing or incorrect pinned upstream provenance"),
                    (origin, origin.read_bytes().replace(revision.encode(), b"0" * 40), "Missing or incorrect pinned upstream provenance"),
                    (vcs, vcs.read_bytes().replace(revision.encode(), b"0" * 40), "Unexpected upstream VCS provenance"),
                    (lock, lock.read_bytes().replace(checksum.encode(), b"0" * 64), "Unexpected locked upstream package"),
                ):
                    original = file.read_bytes()
                    if bad is None:
                        file.unlink()
                    else:
                        file.write_bytes(bad)
                    try:
                        with self.assertRaisesRegex(ValueError, reason):
                            collect(metadata, "aarch64-apple-darwin", supplemental, root / "rejected")
                        self.assertFalse((root / "rejected").exists())
                    finally:
                        file.write_bytes(original)

    def test_actual_locked_target_metadata_drives_notices_for_linked_dependencies(self):
        with tempfile.TemporaryDirectory(prefix="gateway-notice-metadata-") as directory:
            root = Path(directory)
            crates = ("root", "normal", "builddep", "devonly", "transitive")
            for name in crates:
                crate = root / name
                (crate / "src").mkdir(parents=True)
                (crate / "src/lib.rs").write_text("// Synthetic package.\n")
                (crate / "LICENSE").write_text(f"Synthetic notice for {name}.\n")
                manifest = (f'[package]\nname="{name}"\nversion="0.1.0"\nedition="2021"\nlicense="MIT"\n')
                if name == "root":
                    manifest += ('[dependencies]\nnormal={path="../normal"}\n'
                                 '[build-dependencies]\nbuilddep={path="../builddep"}\n'
                                 '[dev-dependencies]\ndevonly={path="../devonly"}\n')
                elif name == "normal":
                    manifest += '[dependencies]\ntransitive={path="../transitive"}\n'
                (crate / "Cargo.toml").write_text(manifest)
            manifest = root / "root/Cargo.toml"
            subprocess.run(["cargo", "generate-lockfile", "--offline", "--manifest-path", str(manifest)], check=True, capture_output=True)
            target = next(line.removeprefix("host: ") for line in subprocess.check_output(
                ["rustc", "-vV"], text=True).splitlines() if line.startswith("host: "))
            output = root / "notices"
            supplemental = root / "supplemental"
            supplemental.mkdir()
            subprocess.run([sys.executable, "-B", str(ROOT / "scripts/cargo-release-notices.py"),
                            str(manifest), str(output), "--supplemental", str(supplemental),
                            "--target", target], check=True, capture_output=True)
            self.assertEqual({p.name for p in output.iterdir()}, {
                "INDEX.txt", "normal-0.1.0", "builddep-0.1.0", "transitive-0.1.0"})
            for name in ("normal", "builddep", "transitive"):
                self.assertEqual((output / f"{name}-0.1.0/LICENSE").read_bytes(), (root / name / "LICENSE").read_bytes())
            index = (output / "INDEX.txt").read_text()
            self.assertIn(f"Target: {target}", index)
            self.assertNotIn("devonly-", index)


if __name__ == "__main__":
    unittest.main()
