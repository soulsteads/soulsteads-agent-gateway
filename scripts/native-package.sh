#!/usr/bin/env bash
# Build and verify local native packages from the locked source tree.
set -euo pipefail
umask 077

[[ $# == 2 ]] || { printf 'Usage: %s BINARY OUTPUT_DIR\n' "$0" >&2; exit 2; }
binary=$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$1")
out=$(python3 -c 'import os,sys; print(os.path.abspath(sys.argv[1]))' "$2")
root=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
name=soulsteads-agent-gateway
[[ -f "$binary" && -x "$binary" ]] || { echo 'binary must be executable' >&2; exit 1; }
arch=
case "$(uname -s):$(uname -m)" in
    Linux:x86_64) platform=linux-x86_64; target=x86_64-unknown-linux-gnu; arch=amd64 ;;
    Linux:aarch64) platform=linux-aarch64; target=aarch64-unknown-linux-gnu; arch=arm64 ;;
    Darwin:x86_64) platform=macos-x86_64; target=x86_64-apple-darwin ;;
    Darwin:arm64) platform=macos-arm64; target=aarch64-apple-darwin ;;
    *) echo 'unsupported native package host' >&2; exit 1 ;;
esac
version=$(python3 -c 'import sys,tomllib; print(tomllib.load(open(sys.argv[1], "rb"))["package"]["version"])' "$root/Cargo.toml")
mkdir -p "$out"
stage=$(mktemp -d "$out/.gateway-native.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
bundle="$name-$platform"
dist="$stage/$bundle"
mkdir "$dist" "$stage/extracted" "$stage/home" "$stage/debian"
install -m 755 "$binary" "$dist/$name"
install -m 644 "$root/LICENSE" "$root/NOTICE" "$root/README.md" "$root/third_party/MPL-SOURCE.md" "$dist/"
python3 -B "$root/scripts/cargo-release-notices.py" "$root/Cargo.toml" "$dist/dependency-notices" \
    --target "$target" --supplemental "$root/third_party/cargo-notices"

archive="$stage/$bundle.tar.gz"
python3 - "$archive" "$dist" <<'PY'
import gzip
from pathlib import Path
import sys
import tarfile

archive, bundle = map(Path, sys.argv[1:])
with archive.open("wb") as stream, gzip.GzipFile(filename="", mode="wb", fileobj=stream, mtime=0) as compressed:
    with tarfile.open(fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT) as package:
        for path in sorted(bundle.rglob("*")):
            if path.is_symlink():
                raise SystemExit(f"Unexpected symlink: {path}")
            if path.is_dir():
                continue
            member = tarfile.TarInfo(path.relative_to(bundle.parent).as_posix())
            member.mode = 0o755 if path == bundle / "soulsteads-agent-gateway" else 0o644
            member.size = path.stat().st_size
            with path.open("rb") as payload:
                package.addfile(member, payload)
PY
tar -xzf "$archive" -C "$stage/extracted"
extract="$stage/extracted/$bundle"
diff -rq "$dist" "$extract"
smoke() {
    local executable=$1
    [[ "$(env -i HOME="$stage/home" XDG_CONFIG_HOME="$stage/home/config" PATH=/usr/bin:/bin "$executable" --version)" == "$name $version" ]]
}
smoke "$extract/$name"
payload=("$archive")
if [[ -n "$arch" ]]; then
    deb=$(python3 -B "$root/scripts/package-deb.py" "$dist" "$stage/debian")
    [[ "$(dpkg-deb -f "$deb" Architecture)" == "$arch" ]]
    [[ "$(dpkg-deb -f "$deb" Version)" == "$version-1" ]]
    dpkg-deb -x "$deb" "$stage/debian-installed"
    cmp "$extract/$name" "$stage/debian-installed/usr/bin/$name"
    doc="$stage/debian-installed/usr/share/doc/$name"
    cmp "$dist/MPL-SOURCE.md" "$doc/MPL-SOURCE.md"
    diff -rq "$dist/dependency-notices" "$doc/dependency-notices"
    smoke "$stage/debian-installed/usr/bin/$name"
    payload+=("$deb")
fi
for file in "${payload[@]}"; do
    (
        cd "$(dirname "$file")"
        shasum -a 256 "${file##*/}" > "${file##*/}.sha256"
        shasum -a 256 -c "${file##*/}.sha256"
    )
    mv -- "$file" "$file.sha256" "$out/"
done
printf 'Qualified %s %s packages in %s\n' "$name" "$version" "$out"
