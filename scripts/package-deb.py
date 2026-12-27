#!/usr/bin/env python3
"""Turn the locally built Linux release bundle into a Debian binary package."""
import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import runpy

PACKAGE = 'soulsteads-agent-gateway'
BINARY = PACKAGE
DESCRIPTION = 'Policy-controlled gateway for agent operations'
ROOT = Path(__file__).resolve().parents[1]

# Existing build-owned, locked source bundle is independently verified in CI.
_PLATFORM_ELF = runpy.run_path(str(ROOT / "vendor/soulsteads-platform/platform_elf_projection.py"))
READELF_TEXT_LIMIT = 16 * 1024 * 1024

# Debian 13/Ubuntu 24.04 package names for the native GNU/Linux ABI. Stop
# rather than guessing if the release binary gains a new library dependency.
SONAMES = {
    'ld-linux-x86-64.so.2': 'libc6',
    'ld-linux-aarch64.so.1': 'libc6',
    'libc.so.6': 'libc6',
    'libdl.so.2': 'libc6',
    'libm.so.6': 'libc6',
    'libpthread.so.0': 'libc6',
    'libresolv.so.2': 'libc6',
    'librt.so.1': 'libc6',
    'libatomic.so.1': 'libatomic1',
    'libgcc_s.so.1': 'libgcc-s1',
    'libsqlite3.so.0': 'libsqlite3-0',
    'libssl.so.3': 'libssl3t64',
    'libcrypto.so.3': 'libssl3t64',
    'libstdc++.so.6': 'libstdc++6',
    'libz.so.1': 'zlib1g',
    'libzstd.so.1': 'libzstd1',
}


def elf_dependencies(binary):
    elf = subprocess.check_output(
        ['readelf', '-WhdV', binary], text=True, env={**os.environ, 'LC_ALL': 'C'},
    )
    machine = re.search(r'^\s*Machine:\s+([^\n]+?)\s*$', elf, re.M)
    architectures = {'Advanced Micro Devices X86-64': 'amd64', 'AArch64': 'arm64'}
    architecture = architectures.get(machine[1]) if machine else None
    if not architecture:
        raise SystemExit('Expected an amd64 or arm64 GNU/Linux release executable')
    packages = _PLATFORM_ELF["project_needed_packages"](
        elf, sonames=SONAMES,
        version_rules=(("GLIBC", "libc6"), ("OPENSSL", "libssl3t64")),
        abi_floor_markers=(("GLIBC", "GLIBC_ABI_DT_RELR", "2.36"),),
        max_text_chars=READELF_TEXT_LIMIT,
    )
    return architecture, ', '.join(sorted(packages | {'ca-certificates'}))


def regular(path):
    if path.is_symlink() or not path.is_file() or not path.stat().st_size:
        raise SystemExit(f'Missing, empty, or invalid release file: {path.name}')
    return path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('bundle', type=Path, help='staged release bundle directory')
    parser.add_argument('output', type=Path, help='directory for the .deb')
    args = parser.parse_args()
    bundle = args.bundle
    binary = regular(bundle / BINARY)
    architecture, depends = elf_dependencies(binary)
    version = tomllib.loads((ROOT / 'Cargo.toml').read_text())['package']['version']
    # Cargo SemVer prereleases must sort before the final Debian version.
    upstream, plus, build = version.partition('+')
    version = upstream.replace('-', '~', 1) + plus + build + '-1'
    notices = bundle / 'dependency-notices'
    if notices.is_symlink():
        raise SystemExit('The release notices directory must not be a symlink')
    regular(notices / 'INDEX.txt')
    for path in notices.rglob('*'):
        if path.is_symlink() or not (path.is_dir() or path.is_file()):
            raise SystemExit('Unexpected entry in the release dependency notices')

    args.output.mkdir(parents=True, exist_ok=True)
    output = args.output.resolve() / f'{PACKAGE}_{version}_{architecture}.deb'
    with tempfile.TemporaryDirectory(dir=output.parent, prefix='.deb-build-') as temp:
        work = Path(temp)
        stage = work / 'pkg'
        control = stage / 'DEBIAN'
        bindir = stage / 'usr/bin'
        docs = stage / 'usr/share/doc' / PACKAGE
        for directory in [control, bindir, docs]:
            directory.mkdir(parents=True)
        shutil.copyfile(binary, bindir / BINARY)
        (bindir / BINARY).chmod(0o755)
        for name, dest in [('LICENSE', 'copyright'), ('NOTICE', 'NOTICE'), ('MPL-SOURCE.md', 'MPL-SOURCE.md')]:
            shutil.copyfile(regular(bundle / name), docs / dest)
        shutil.copytree(notices, docs / notices.name, copy_function=shutil.copyfile)
        (control / 'control').write_text(
            f'Package: {PACKAGE}\nVersion: {version}\nArchitecture: {architecture}\n'
            f'Section: utils\nPriority: optional\nMaintainer: Soulsteads <soulsteads@gmail.com>\n'
            f'Depends: {depends}\nHomepage: https://github.com/soulsteads/{PACKAGE}\n'
            f'Description: {DESCRIPTION}\n',
        )
        for path in [stage, *stage.rglob('*')]:
            path.chmod(0o755 if path.is_dir() or path == bindir / BINARY else 0o644)
        candidate = work / output.name
        subprocess.run(
            ['dpkg-deb', '--root-owner-group', '-Zxz', '--build', stage, candidate],
            stdout=sys.stderr, check=True,
        )
        candidate.replace(output)
    print(output)


if __name__ == '__main__':
    main()
