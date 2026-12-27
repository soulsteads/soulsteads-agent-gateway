"""Product acceptance for approved shared build-only projections."""
from pathlib import Path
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
