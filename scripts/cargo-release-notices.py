#!/usr/bin/env python3
"""Collect notices from the locked, target-filtered Cargo dependency graph."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import runpy
import tomllib

notice_name = re.compile(r"^(LICEN[CS]E|COPYING|NOTICE|COPYRIGHT)([._-]|$)|-LICENSE$", re.I)
safe_package = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.+-]*")


# Build-owned, pinned component; native CI checks the exact source bundle.
linked_dependencies = runpy.run_path(str(
    Path(__file__).resolve().parents[1] / "vendor/soulsteads-platform/platform_cargo_deps.py"
))["linked_dependencies"]

# These two macOS-selected registry archives omit standalone license text.
# Preserve the exact upstream revision and its full Apple SDK caveat; never
# treat a declared SPDX string or provenance marker as a release notice.
_OBJC2_PINS = {
    "objc2-core-foundation-0.3.2": "2a180dd8642fa45cdb7dd721cd4c11b1cadd4929ce112ebd8b9f5803cc79d536",
    "objc2-system-configuration-0.3.2": "7216bd11cbda54ccabcab84d523dc93b858ec75ecfb3a7d89513fa22464da396",
}
_OBJC2_REVISION = "7b1abfd750a2cacaea71d6a56ecfb83cb7de560b"
_OBJC2_NOTICE_SHA256 = "7f976f7e9cb2d87df7230606feb932c3f21ac0e664045a775b600046ff850c54"
_REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"


def objc2_origin(crate, name):
    return (
        f"Registry archive: https://static.crates.io/crates/{crate}/{name}.crate\n"
        f"Archive SHA-256: {_OBJC2_PINS[name]}\n"
        f"Cargo VCS revision: {_OBJC2_REVISION}\n"
        f"Cargo VCS path: framework-crates/{crate}\n"
        f"Upstream LICENSE.md: https://github.com/madsmtm/objc2/blob/{_OBJC2_REVISION}/LICENSE.md\n"
        f"LICENSE.md SHA-256: {_OBJC2_NOTICE_SHA256}\n"
    ).encode("utf-8")


def validate_objc2_notice(metadata, package, name, source, more):
    """Require the complete, exact pinned upstream notice and provenance."""
    crate = package["name"]
    lock = tomllib.loads((Path(metadata["workspace_root"]) / "Cargo.lock").read_text())
    matches = [entry for entry in lock["package"]
               if entry["name"] == crate and entry["version"] == package["version"]]
    if (package["source"] != _REGISTRY or package["license"] != "Zlib OR Apache-2.0 OR MIT"
            or package["repository"] != "https://github.com/madsmtm/objc2"
            or len(matches) != 1 or matches[0].get("source") != _REGISTRY
            or matches[0].get("checksum") != _OBJC2_PINS[name]):
        raise ValueError(f"Unexpected locked upstream package: {name}")
    vcs = source / ".cargo_vcs_info.json"
    expected_vcs = {"git": {"sha1": _OBJC2_REVISION},
                    "path_in_vcs": f"framework-crates/{crate}"}
    if (vcs.is_symlink() or not vcs.is_file()
            or json.loads(vcs.read_text()) != expected_vcs):
        raise ValueError(f"Unexpected upstream VCS provenance: {name}")
    origin, notice = more / "ORIGIN.txt", more / "LICENSE.md"
    if (more.is_symlink() or not more.is_dir()
            or origin.is_symlink() or not origin.is_file()
            or origin.read_bytes() != objc2_origin(crate, name)):
        raise ValueError(f"Missing or incorrect pinned upstream provenance: {name}")
    if (notice.is_symlink() or not notice.is_file()
            or hashlib.sha256(notice.read_bytes()).hexdigest() != _OBJC2_NOTICE_SHA256):
        raise ValueError(f"Missing or altered pinned upstream license: {name}")


def collect(metadata, target, supplemental, output):
    included = linked_dependencies(metadata)
    packages = sorted(metadata["packages"], key=lambda package: (package["name"], package["version"]))
    rows = ["Cargo dependency notices", f"Target: {target}", ""]
    plan = []
    visited = set()
    for package in packages:
        if package["id"] not in included:
            continue
        name = f"{package['name']}-{package['version']}"
        if not safe_package.fullmatch(name) or name in visited:
            raise ValueError(f"Unsafe or ambiguous dependency directory: {name}")
        visited.add(name)
        source = Path(package["manifest_path"]).resolve().parent
        files = {
            file.relative_to(source).as_posix(): file for file in source.rglob("*")
            if file.is_file() and not file.is_symlink() and notice_name.search(file.name)
        }
        if package["license_file"]:
            declared = source / package["license_file"]
            if declared.is_symlink() or not declared.is_file() or not declared.resolve().is_relative_to(source):
                raise ValueError(f"Invalid declared license file: {name}")
            files[declared.relative_to(source).as_posix()] = declared
        more = supplemental / name
        if name in _OBJC2_PINS:
            validate_objc2_notice(metadata, package, name, source, more)
        if more.is_dir():
            if more.is_symlink() or not (more / "ORIGIN.txt").is_file():
                raise ValueError(f"Missing supplemental provenance: {name}")
            for file in more.iterdir():
                if file.is_symlink() or not file.is_file():
                    raise ValueError(f"Invalid supplemental notice file: {name}/{file.name}")
                # Retain registry bytes unless a separate supplemental file differs.
                if file.name in files and files[file.name].read_bytes() != file.read_bytes():
                    raise ValueError(f"Conflicting packaged and supplemental license file: {name}/{file.name}")
                files[file.name] = file
        if not any(file != "ORIGIN.txt" for file in files):
            raise ValueError(f"No license text or notice for {name}; add verified upstream files with ORIGIN.txt")
        if any(not file.read_bytes().strip() for file in files.values()):
            raise ValueError(f"Empty license or provenance file: {name}")
        rows += [f"{name} | {package['license'] or 'see included license files'}", *(f"  {file}" for file in sorted(files))]
        plan.extend((output / name / relative, file) for relative, file in files.items())
    output.mkdir()
    for destination, source in plan:
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, destination)
    (output / "INDEX.txt").write_text("\n".join(rows) + "\n", encoding="utf-8")
    print(f"Collected {len(visited)} Cargo dependencies for {target}.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--supplemental", type=Path, required=True)
    parser.add_argument("--target")
    parser.add_argument("--features")
    parser.add_argument("--no-default-features", action="store_true")
    args = parser.parse_args()
    target = args.target or subprocess.check_output(["rustc", "-vV"], text=True).split("host: ", 1)[1].splitlines()[0]
    metadata_args = [
        "cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform", target,
        "--manifest-path", str(args.manifest.resolve()),
    ]
    if args.features:
        metadata_args += ["--features", args.features]
    if args.no_default_features:
        metadata_args.append("--no-default-features")
    try:
        collect(json.loads(subprocess.check_output(metadata_args)), target, args.supplemental, args.output)
    except ValueError as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
