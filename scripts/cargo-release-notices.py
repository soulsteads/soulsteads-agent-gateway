#!/usr/bin/env python3
"""Collect notices from the locked, target-filtered Cargo dependency graph."""
import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess

notice_name = re.compile(r"^(LICEN[CS]E|COPYING|NOTICE|COPYRIGHT)([._-]|$)|-LICENSE$", re.I)
safe_package = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.+-]*")


def linked_dependencies(metadata):
    graph = metadata["resolve"]
    nodes = {node["id"]: node for node in graph["nodes"]}
    root = graph["root"]
    if root not in nodes:
        raise ValueError("Use the application manifest with a single root package.")
    pending = [root]
    included = set()
    while pending:
        current = pending.pop()
        if current in included:
            continue
        included.add(current)
        pending.extend(
            item["pkg"] for item in nodes[current]["deps"]
            if any(kind["kind"] != "dev" for kind in item["dep_kinds"])
        )
    return included - {root}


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
