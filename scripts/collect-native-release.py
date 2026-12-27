#!/usr/bin/env python3
"""Record and verify the four native Gateway package artifacts for one CI run."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import tomllib

# Build-time helper, pinned and verified in vendor/soulsteads-platform.sha256.
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "vendor" / "soulsteads-platform"))
from platform_release import generate_checksums, read_manifest

NAME = "soulsteads-agent-gateway"
ARTIFACT = "gateway-native-"
MATRIX = {
    "linux-x86_64": ("ubuntu-24.04", "x86_64-unknown-linux-gnu", "Linux", "x86_64", "amd64"),
    "linux-aarch64": ("ubuntu-24.04-arm", "aarch64-unknown-linux-gnu", "Linux", "aarch64", "arm64"),
    "macos-x86_64": ("macos-15-intel", "x86_64-apple-darwin", "macOS", "x86_64", None),
    "macos-arm64": ("macos-15", "aarch64-apple-darwin", "macOS", "arm64", None),
}
NOTICE_FILES = {"LICENSE", "NOTICE", "README.md", "MPL-SOURCE.md", "dependency-notices/INDEX.txt"}


def require(predicate, message):
    if not predicate:
        raise ValueError(message)


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def git(*arguments):
    return subprocess.check_output(["git", *arguments], text=True).strip()


def context():
    revision = git("rev-parse", "HEAD")
    tree = git("rev-parse", "HEAD^{tree}")
    event = os.environ["GITHUB_EVENT_NAME"]
    ref = os.environ["GITHUB_REF"]
    expected = os.environ.get("EXPECTED_MAIN_SHA", "")
    require(revision == os.environ["GITHUB_SHA"], "Checkout differs from the workflow event SHA")
    require(bool(re.fullmatch(r"[0-9a-f]{40}", revision)), "Invalid checkout SHA")
    run = os.environ["GITHUB_RUN_ID"]
    attempt = os.environ["GITHUB_RUN_ATTEMPT"]
    require(run.isdecimal() and attempt.isdecimal(), "Invalid workflow run identity")
    if event == "workflow_dispatch":
        require(ref == "refs/heads/main" and expected == revision, "Manual qualification requires the exact expected main SHA")
        source = {"expected_main_sha": expected}
    elif event == "pull_request":
        with Path(os.environ["GITHUB_EVENT_PATH"]).open() as stream:
            pull = json.load(stream)["pull_request"]
        parents = [pull["base"]["sha"], pull["head"]["sha"]]
        # Pretty formats hide merge parents at the shallow checkout boundary.
        headers = git("cat-file", "commit", "HEAD").split("\n\n", 1)[0]
        checkout_parents = [
            line.removeprefix("parent ") for line in headers.splitlines() if line.startswith("parent ")
        ]
        require(
            pull["base"]["ref"] == "main"
            and re.fullmatch(r"refs/pull/[0-9]+/merge", ref)
            and checkout_parents == parents,
            "Pull request checkout differs from the event's base and head merge preview",
        )
        source = {"base_sha": parents[0], "head_sha": parents[1]}
    else:
        raise ValueError(f"Unsupported event: {event}")
    with Path("Cargo.toml").open("rb") as stream:
        version = tomllib.load(stream)["package"]["version"]
    require(bool(re.fullmatch(r"[0-9]+(?:\.[0-9]+){2}", version)), "Invalid native package version")
    return {
        "revision": revision,
        "tree": tree,
        "version": version,
        "cargo_lock_sha256": sha256(Path("Cargo.lock")),
        "event": event,
        "ref": ref,
        "run_id": run,
        "run_attempt": attempt,
        "source": source,
        "eligible_for_staging": event == "workflow_dispatch",
    }


def package_names(platform, version):
    _, _, _, _, architecture = MATRIX[platform]
    names = [f"{NAME}-{platform}.tar.gz"]
    if architecture is not None:
        names.append(f"{NAME}_{version}-1_{architecture}.deb")
    return names


def platform_receipt(common, platform):
    runner, target, system, machine, architecture = MATRIX[platform]
    return common | {
        "platform": platform,
        "runner": runner,
        "target": target,
        "runner_os": system,
        "machine": machine,
        "debian_architecture": architecture,
    }


def write_json(path, data):
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def require_names(directory, expected):
    require(directory.is_dir() and not directory.is_symlink(), f"Missing artifact directory: {directory}")
    actual = {path.name for path in directory.iterdir()}
    require(actual == expected, f"{directory}: missing {sorted(expected - actual)}, unexpected {sorted(actual - expected)}")


def regular_file(path):
    require(path.is_file() and not path.is_symlink(), f"Expected a regular artifact file: {path}")
    return path


def read_sidecar(path):
    package = regular_file(path)
    checksum = regular_file(path.with_name(path.name + ".sha256"))
    value = sha256(package)
    require(checksum.read_text(encoding="ascii") == f"{value}  {package.name}\n", f"Invalid checksum for {package.name}")
    return value


def record(directory, common, platform):
    receipt = platform_receipt(common, platform)
    require(os.environ["RUNNER_OS"] == receipt["runner_os"], "Unexpected OS for native package")
    machine = subprocess.check_output(["uname", "-m"], text=True).strip()
    require(machine == receipt["machine"], "Unexpected CPU architecture for native package")
    names = package_names(platform, common["version"])
    require_names(directory, {entry for name in names for entry in (name, name + ".sha256")})
    for name in names:
        read_sidecar(directory / name)
    write_json(directory / "provenance.json", receipt)


def binary_architecture(header, platform):
    if platform.startswith("linux-"):
        machines = {"linux-x86_64": 62, "linux-aarch64": 183}
        require(header[:7] == b"\x7fELF\x02\x01\x01", f"Expected 64-bit little-endian ELF for {platform}")
        require(len(header) >= 20 and struct.unpack_from("<H", header, 18)[0] == machines[platform], f"Incorrect ELF machine for {platform}")
    else:
        machines = {"macos-x86_64": 0x01000007, "macos-arm64": 0x0100000C}
        require(header[:4] == b"\xcf\xfa\xed\xfe", f"Expected 64-bit thin Mach-O for {platform}")
        require(len(header) >= 8 and struct.unpack_from("<I", header, 4)[0] == machines[platform], f"Incorrect Mach-O machine for {platform}")


def inspect_archive(path, platform):
    root = f"{NAME}-{platform}"
    files = {}
    with tarfile.open(path, "r:gz") as bundle:
        seen = set()
        for member in bundle:
            name = member.name
            components = name.split("/")
            require(
                components[0] == root and all(part not in {"", ".", ".."} for part in components)
                and "\\" not in name and name not in seen,
                f"Unexpected archive path: {name}",
            )
            seen.add(name)
            if member.isdir():
                continue
            require(
                member.isfile() and len(components) >= 2 and member.size > 0,
                f"Invalid archive member: {name}",
            )
            relative = "/".join(components[1:])
            require(
                relative == NAME or relative in NOTICE_FILES or relative.startswith("dependency-notices/"),
                f"Unexpected archive member: {name}",
            )
            with bundle.extractfile(member) as stream:
                if relative == NAME:
                    require(bool(member.mode & 0o111), f"Archive executable is not executable: {name}")
                    binary_architecture(stream.read(32), platform)
                    stream.seek(0)
                files[relative] = hashlib.file_digest(stream, "sha256").hexdigest()
    require(({NAME} | NOTICE_FILES) <= files.keys(), f"Missing binary or notices in {path.name}")
    return files


def inspect_debian(path, version, architecture, archive_files):
    def field(name):
        return subprocess.check_output(["dpkg-deb", "-f", path, name], text=True).strip()

    require(
        [field(name) for name in ("Package", "Version", "Architecture")] == [NAME, version + "-1", architecture],
        f"Wrong Debian package identity: {path.name}",
    )
    dependencies = field("Depends")
    glibc = re.search(r"(?:^|, )libc6 \(>= ([0-9]+(?:\.[0-9]+)+)\)(?:,|$)", dependencies)
    require(glibc is not None, f"No glibc floor recorded in {path.name}")
    docs = f"usr/share/doc/{NAME}"
    files = {
        f"usr/bin/{NAME}": archive_files[NAME],
        f"{docs}/copyright": archive_files["LICENSE"],
    }
    files.update({
        f"{docs}/{entry}": value for entry, value in archive_files.items()
        if entry not in {NAME, "LICENSE", "README.md"}
    })
    required = set(files)
    actual = set()
    with subprocess.Popen(["dpkg-deb", "--fsys-tarfile", path], stdout=subprocess.PIPE) as process:
        try:
            with tarfile.open(fileobj=process.stdout, mode="r|") as payload:
                for member in payload:
                    name = member.name.removeprefix("./")
                    if member.isdir():
                        continue
                    require(member.isfile() and name in required - actual, f"Unexpected Debian payload: {member.name}")
                    actual.add(name)
                    if name == f"usr/bin/{NAME}":
                        require(bool(member.mode & 0o111), f"Debian executable is not executable: {path.name}")
                    with payload.extractfile(member) as stream:
                        value = hashlib.file_digest(stream, "sha256").hexdigest()
                    require(value == files[name], f"Debian payload differs from the native archive: {name}")
        except (ValueError, OSError, tarfile.TarError):
            process.terminate()
            raise
        require(process.wait() == 0, f"Invalid Debian filesystem archive: {path.name}")
    require(actual == required, f"Missing Debian payload: {sorted(required - actual)}")
    return {"glibc": glibc[1], "debian_depends": dependencies}


def collect(directory, output, common):
    prefix = f"{ARTIFACT}{common['run_attempt']}-"
    require_names(directory, {prefix + platform for platform in MATRIX})
    require(not output.exists() and not output.is_symlink(), f"Collection destination already exists: {output}")
    receipt = {"schema": 1} | common | {"platforms": {}}
    validated = {}
    for platform, (_, _, _, _, architecture) in MATRIX.items():
        source = directory / (prefix + platform)
        names = package_names(platform, common["version"])
        require_names(source, {"provenance.json"} | {entry for name in names for entry in (name, name + ".sha256")})
        platform_info = platform_receipt(common, platform)
        actual = json.loads(regular_file(source / "provenance.json").read_text(encoding="utf-8"))
        require(actual == platform_info, f"Build provenance mismatch for {platform}")
        sums = {name: read_sidecar(source / name) for name in names}
        archive_files = inspect_archive(source / names[0], platform)
        if architecture is not None:
            platform_info |= inspect_debian(source / names[1], common["version"], architecture, archive_files)
        receipt["platforms"][platform] = platform_info | {"assets": sums}
        validated.update({name: (source / name, sums[name]) for name in names})

    with tempfile.TemporaryDirectory(prefix=".gateway-aggregate-", dir=output.parent) as temp:
        staging = Path(temp) / "aggregate"
        staging.mkdir()
        for name, (source, value) in validated.items():
            target = staging / name
            shutil.copyfile(source, target)
            require(sha256(target) == value, f"Copied artifact checksum differs: {name}")
        write_json(staging / "provenance.json", receipt)
        manifest = {name: value for name, (_, value) in validated.items()}
        manifest["provenance.json"] = sha256(staging / "provenance.json")
        checksum_file = generate_checksums(staging, manifest)
        require(read_manifest(checksum_file.read_bytes(), manifest) == manifest,
                "Aggregate manifest differs from verified checksums")
        staging.rename(output)
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("check")
    record_command = commands.add_parser("record")
    record_command.add_argument("platform", choices=MATRIX)
    record_command.add_argument("directory", type=Path)
    collect_command = commands.add_parser("collect")
    collect_command.add_argument("directory", type=Path)
    collect_command.add_argument("output", type=Path)
    args = parser.parse_args()
    try:
        common = context()
        if args.command == "record":
            record(args.directory, common, args.platform)
        elif args.command == "collect":
            receipt = collect(args.directory, args.output, common)
            print(f"Verified {len(receipt['platforms'])} native platforms for Gateway {common['version']} at {common['revision']}")
            print(f"Eligible for separate release staging: {str(common['eligible_for_staging']).lower()}")
    except (ValueError, OSError, KeyError, tarfile.TarError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Native package verification failed: {error}\n")


if __name__ == "__main__":
    main()
