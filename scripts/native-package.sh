#!/usr/bin/env bash
# Build a local native archive and smoke the extracted executable. Never uploads.
set -euo pipefail

usage() {
  echo "Usage: scripts/native-package.sh BINARY OUTPUT_DIR" >&2
  exit 2
}

[[ $# == 2 ]] || usage
binary=$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$1")
out=$(python3 -c 'import os,sys; print(os.path.abspath(sys.argv[1]))' "$2")
root=$(git rev-parse --show-toplevel)
[[ -f "$binary" && -x "$binary" ]] || { echo "binary must be executable" >&2; exit 1; }
for file in LICENSE NOTICE README.md; do
  [[ -f "$root/$file" ]] || { echo "missing package file: $file" >&2; exit 1; }
done

case "$(uname -s):$(uname -m)" in
  Linux:x86_64) platform=linux-x86_64 ;;
  Darwin:arm64) platform=macos-arm64 ;;
  *) echo "unsupported native package host: $(uname -s):$(uname -m)" >&2; exit 1 ;;
esac
mkdir -p "$out"
stage=$(mktemp -d "${TMPDIR:-/tmp}/gateway-native.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT
bundle="soulsteads-agent-gateway-$platform"
archive="$out/$bundle.tar.gz"
# Use the same deterministic tar and gzip metadata on Linux and macOS. The
# executable is directly inside the platform directory, like other native tools.
python3 - "$archive" "$bundle" "$root" "$binary" <<'PY'
import gzip
import hashlib
import pathlib
import sys
import tarfile

archive, bundle, root, binary = sys.argv[1:]
archive, root, binary = map(pathlib.Path, (archive, root, binary))
files = [(root / name, 0o644) for name in ("LICENSE", "NOTICE", "README.md")]
files.append((binary, 0o755))
with archive.open("wb") as stream, gzip.GzipFile(filename="", mode="wb", fileobj=stream, mtime=0) as compressed:
    with tarfile.open(fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT) as package:
        for path, mode in files:
            name = path.name if mode == 0o644 else "soulsteads-agent-gateway"
            member = tarfile.TarInfo(f"{bundle}/{name}")
            member.mode = mode
            member.size = path.stat().st_size
            with path.open("rb") as source:
                package.addfile(member, source)
digest = hashlib.sha256()
with archive.open("rb") as stream:
    for block in iter(lambda: stream.read(1024 * 1024), b""):
        digest.update(block)
archive.with_name(archive.name + ".sha256").write_text(f"{digest.hexdigest()}  {archive.name}\n", encoding="ascii")
PY

extract="$stage/extracted"
mkdir "$extract"
tar -xzf "$archive" -C "$extract"
expected=$(printf '%s/%s\n' "$bundle" LICENSE "$bundle" NOTICE "$bundle" README.md "$bundle" soulsteads-agent-gateway)
actual=$(tar -tzf "$archive" | grep -v '/$' | LC_ALL=C sort)
[[ "$actual" == "$expected" ]] || { printf 'unexpected archive inventory:\n%s\n' "$actual" >&2; exit 1; }
for doc in LICENSE NOTICE README.md; do
  cmp "$root/$doc" "$extract/$bundle/$doc"
done
cmp "$binary" "$extract/$bundle/soulsteads-agent-gateway"
smoke_home="$stage/home"
mkdir -m 0700 "$smoke_home"
version=$(HOME="$smoke_home" XDG_CONFIG_HOME="$smoke_home/config" "$extract/$bundle/soulsteads-agent-gateway" --version)
[[ "$version" == "soulsteads-agent-gateway $(sed -n 's/^version = "\([^"]*\)"/\1/p' "$root/Cargo.toml" | head -1)" ]]
printf 'Native archive %s; SHA-256 manifest written; executable and docs verified; installed --version smoke: %s\n' "$archive" "$version"
