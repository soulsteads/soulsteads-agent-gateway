# Native Gateway packages

[Back to all guides](guide.md)

Choose the appropriate release asset and verify its checksum before installing. Installing the binary does not itself establish a policy, enroll an owner or authorize a workload. Use [first run](first-run.md) afterwards.

Choose the archive for your operating system and CPU. Both Linux targets also have a Debian package.

| Host | Native archive | Debian package for v0.3.1 |
| --- | --- | --- |
| Linux x86-64 | `soulsteads-agent-gateway-linux-x86_64.tar.gz` | `soulsteads-agent-gateway_0.3.1-1_amd64.deb` |
| Linux ARM64 | `soulsteads-agent-gateway-linux-aarch64.tar.gz` | `soulsteads-agent-gateway_0.3.1-1_arm64.deb` |
| macOS Intel | `soulsteads-agent-gateway-macos-x86_64.tar.gz` | |
| macOS Apple silicon | `soulsteads-agent-gateway-macos-arm64.tar.gz` | |

The v0.3.1 Linux archives require glibc 2.39 or newer. The Ubuntu 24.04 qualification runners use glibc 2.39.
Read the exact architecture-specific floor in `provenance.json` under
`platforms.<platform>.glibc` before deploying a tar archive. Check your host with
`getconf GNU_LIBC_VERSION`. Debian also checks the recorded `libc6` and other
shared-library dependencies during installation. macOS builds are qualified
on macOS 15 for both architectures.

## Install

Download the package, `SHA256SUMS`, and `provenance.json` from your trusted release source. Verify the chosen file against its exact manifest entry before installing. If you downloaded every file together, run `shasum -a 256 -c SHA256SUMS` in that directory.

For a single archive, use its actual filename in this Linux x86-64 example. The test requires exactly one checksum record.

```sh
asset=soulsteads-agent-gateway-linux-x86_64.tar.gz
checksum=$(awk -v asset="$asset" '$2==asset{print; n++} END{exit n!=1}' SHA256SUMS) &&
  printf '%s\n' "$checksum" | shasum -a 256 -c - &&
  tar -xzf "$asset" &&
  ./soulsteads-agent-gateway-linux-x86_64/soulsteads-agent-gateway --version
```

For Debian, verify the package in the same way using its filename, then install it.

```sh
sudo apt-get install ./soulsteads-agent-gateway_0.3.1-1_amd64.deb
soulsteads-agent-gateway --version
```

Keep `LICENSE`, `NOTICE`, `dependency-notices/` and `MPL-SOURCE.md` when
redistributing the archive. Debian installs these materials under
`/usr/share/doc/soulsteads-agent-gateway/`. Use the [service guide](service.md)
to configure the installed command and the [recovery guide](recovery.md) before
upgrading an existing deployment.

## Qualify and hand off a candidate

Dispatch the native workflow on main after pinning the exact immutable commit.

```sh
repo=soulsteads/soulsteads-agent-gateway
sha=$(gh api "repos/$repo/branches/main" --jq .commit.sha)
gh workflow run native-package.yml --repo "$repo" --ref main -f expected_sha="$sha"
gh run list --repo "$repo" --workflow native-package.yml --branch main --commit "$sha"
```

Select the resulting successful `workflow_dispatch` run on that exact commit.
Use its run ID and attempt number to download and verify the aggregate.

```sh
# Set these from the exact successful GitHub Actions run.
run=123456789
attempt=1
gh run download "$run" --repo "$repo" \
  --name "gateway-verified-main-$sha-attempt-$attempt" --dir gateway-native-assets
cd gateway-native-assets
shasum -a 256 -c SHA256SUMS
jq '{revision,tree,run_id,run_attempt,event,ref,eligible_for_staging}' provenance.json
```

Check all six packages, the source tree, commit, and run identity against the
qualification record. The aggregate must report `workflow_dispatch`,
`refs/heads/main`, and `eligible_for_staging: true`. Automatic pull-request
qualification runs the two Linux package jobs for review only. macOS packages
and the complete four-platform aggregate run only when you dispatch the
workflow manually with the exact main commit. If a release matrix attempt
fails, rerun all jobs so each input comes from the same attempt.

Hand off the verified aggregate and exact main commit to the release operator
for the separate GitHub draft, asset readback, and publication steps. The
qualification workflow has read-only repository permissions. The existing
[signed OCI procedure](releases.md) uses an explicitly selected local image tag
and a signing key, independently of the native GitHub release.

## Maintain the root installer

`install.sh` is self-contained generated Bash from [Platform at `147755ea`](https://github.com/soulsteads/soulsteads-platform/tree/147755eab640fb8271acab05cb8f6dd97f81062c/tooling/installer). Maintainers can reproduce it from that exact Platform checkout with `python3 -B tooling/installer/generate_dynamic.py gateway --check /absolute/path/to/install.sh`. The existing source verification hook checks the independently fixed generated-script SHA-256. No runtime Platform fetch is needed. The installed CLI is checked against the selected release version; a differing existing executable is not overwritten.
