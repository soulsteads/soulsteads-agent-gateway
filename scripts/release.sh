#!/usr/bin/env bash
# Build, sign, verify, and load a single-image release bundle.
set -euo pipefail

usage() {
    cat >&2 <<'USAGE'
Usage:
  release.sh build IMAGE BUNDLE_DIR PRIVATE_SIGNING_KEY
  release.sh verify BUNDLE_DIR TRUSTED_PUBLIC_KEY
  release.sh load BUNDLE_DIR TRUSTED_PUBLIC_KEY

Set TRIVY_BIN to select a Trivy executable and TRIVY_CACHE_DIR to select a database cache.
Set RELEASE_OFFLINE=1 to use an existing vulnerability database without downloading updates.
Set RELEASE_SOURCE to build a clean checkout other than the one containing this script.
Set RELEASE_ALLOW_DIRTY=1 for a rehearsal using uncommitted source.
USAGE
    exit 2
}

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

payload=(
    image.tar release.json
    dependencies.sbom.cdx.json image.sbom.cdx.json
    dependencies.scan.json image.scan.json
)

verify() (
    cd "$1"
    local public_key=$2 file
    for file in "${payload[@]}" SHA256SUMS SHA256SUMS.sig; do
        [[ -f "$file" && ! -L "$file" ]] || fail "Missing or invalid release file: $file"
    done
    openssl dgst -sha256 -verify "$public_key" -signature SHA256SUMS.sig SHA256SUMS
    # Check the exact manifest file list before sha256sum is allowed to read its paths.
    awk 'NF != 2 || length($1) != 64 || $1 !~ /^[a-f0-9]+$/ { exit 1 } { print $2 }' SHA256SUMS |
        cmp -s - <(printf '%s\n' "${payload[@]}") ||
        fail "Release manifest contains unexpected files"
    sha256sum --check --strict SHA256SUMS
    python3 - <<'PY'
import hashlib
import json
import re
import tarfile

with open("release.json", encoding="utf-8") as file:
    release = json.load(file)
if release["schema"] != 1 or not re.fullmatch(r"sha256:[a-f0-9]{64}", release["image_id"]):
    raise SystemExit("Invalid release metadata")
with tarfile.open("image.tar", mode="r:") as archive:
    entries = json.load(archive.extractfile("manifest.json"))
    if len(entries) != 1 or entries[0]["RepoTags"] != [release["image"]]:
        raise SystemExit("Archive image tag does not match the signed release")
    config = archive.getmember(entries[0]["Config"])
    if not config.isfile() or config.size > 2**20:
        raise SystemExit("Invalid archive image config")
    config_bytes = archive.extractfile(config).read()
    actual = hashlib.sha256(config_bytes).hexdigest()
    if f"sha256:{actual}" != release["image_id"]:
        raise SystemExit("Archive image ID does not match the signed release")
    labels = json.loads(config_bytes)["config"]["Labels"]
    if labels["org.opencontainers.image.revision"] != release["revision"]:
        raise SystemExit("Archive source revision does not match the signed release")
PY
)

build() (
    umask 077
    local image=$1 bundle=$2 private_key=$3
    local script_source source revision dirty=false candidate image_id scanner
    local -a database=(--skip-java-db-update)
    [[ "$image" != *@* && "${image##*/}" == *:* ]] || fail "Specify an explicit, unique release image tag"
    [[ -r "$private_key" ]] || fail "Cannot read the private signing key"
    [[ ! -e "$bundle" && ! -L "$bundle" ]] || fail "Release directory already exists"
    script_source=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
    source=$(git -C "${RELEASE_SOURCE:-$script_source}" rev-parse --show-toplevel)
    revision=$(git -C "$source" rev-parse HEAD)
    if [[ -n $(git -C "$source" status --porcelain) ]]; then
        [[ ${RELEASE_ALLOW_DIRTY:-0} = 1 ]] || fail "Release builds require a clean source checkout"
        dirty=true
    fi
    scanner=${TRIVY_BIN:-trivy}
    command -v "$scanner" >/dev/null || fail "Trivy executable was not found"
    if [[ ${RELEASE_OFFLINE:-0} = 1 ]]; then
        database+=(--skip-db-update --offline-scan)
    fi
    candidate=$(mktemp -d -- "$(dirname -- "$bundle")/.release-build.XXXXXXXX")
    trap 'rm -rf -- "$candidate"' EXIT
    local -a scan=(
        "${database[@]}" --scanners vuln --ignorefile /dev/null
        --severity "UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL" --format json --list-all-pkgs
    )

    "$scanner" fs "${scan[@]}" --pkg-types library --skip-dirs .git --skip-dirs target \
        --output "$candidate/dependencies.scan.json" "$source"
    jq -e 'any(.Results[]?; .Type == "cargo" and (.Packages | length) > 0)' "$candidate/dependencies.scan.json" >/dev/null ||
        fail "Dependency scan did not inventory Cargo.lock"

    docker build --pull --build-arg "RUNTIME_PACKAGE_REFRESH=$(date -u +%Y-%m-%d)" \
        --label "org.opencontainers.image.revision=$revision" --tag "$image" "$source"
    image_id=$(docker image inspect --format '{{.Id}}' "$image")
    # Only the staged archive is scanned and signed. The local tag may be changed later.
    docker image save --output "$candidate/image.tar" "$image"
    "$scanner" image "${scan[@]}" --input "$candidate/image.tar" --output "$candidate/image.scan.json"
    jq -e 'any(.Results[]?; .Class == "os-pkgs" and (.Packages | length) > 0)' "$candidate/image.scan.json" >/dev/null ||
        fail "Image scan did not inventory operating system packages"

    "$scanner" convert --format cyclonedx --output "$candidate/dependencies.sbom.cdx.json" "$candidate/dependencies.scan.json"
    "$scanner" convert --format cyclonedx --output "$candidate/image.sbom.cdx.json" "$candidate/image.scan.json"
    local report
    for report in dependencies image; do
        jq -e '.bomFormat == "CycloneDX" and (.components | length) > 0' "$candidate/$report.sbom.cdx.json" >/dev/null ||
            fail "Cannot produce the $report CycloneDX inventory"
    done

    local findings
    findings=$(jq -r '[.Results[]?.Vulnerabilities[]? |
        select(.Severity == "HIGH" or .Severity == "CRITICAL") |
        "\(.Severity) \(.VulnerabilityID) \(.PkgName) \(.InstalledVersion) → \(.FixedVersion // "unfixed")"] | .[]' "$candidate/dependencies.scan.json")
    [[ -z "$findings" ]] || fail "High or critical dependency vulnerabilities:
$findings"
    findings=$(jq -r '[.Results[]?.Vulnerabilities[]? |
        select(.Severity == "CRITICAL" or (.Severity == "HIGH" and (.FixedVersion // "") != "")) |
        "\(.Severity) \(.VulnerabilityID) \(.PkgName) \(.InstalledVersion) → \(.FixedVersion // "unfixed")"] | .[]' "$candidate/image.scan.json")
    [[ -z "$findings" ]] || fail "Critical or fixable high container image vulnerabilities:
$findings"
    jq -r '[.Results[]?.Vulnerabilities[]? |
        select(.Severity == "HIGH" and (.FixedVersion // "") == "")] |
        "Image scan recorded \(length) unfixed high findings for release review."' "$candidate/image.scan.json"

    jq -n --arg image "$image" --arg image_id "$image_id" --arg revision "$revision" \
        --arg created "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
        --argjson scanner "$("$scanner" version --format json)" --argjson dirty "$dirty" \
        '{schema:1, image:$image, image_id:$image_id, revision:$revision, dirty_source:$dirty,
          created_at:$created, scanner:$scanner}' >"$candidate/release.json"
    (cd "$candidate" && sha256sum -- "${payload[@]}" >SHA256SUMS)
    openssl dgst -sha256 -sign "$private_key" -out "$candidate/SHA256SUMS.sig" "$candidate/SHA256SUMS"
    openssl pkey -in "$private_key" -pubout -out "$candidate/rehearsal-public.pem"
    verify "$candidate" "$candidate/rehearsal-public.pem"
    rm -- "$candidate/rehearsal-public.pem"
    mv -T --no-clobber -- "$candidate" "$bundle"
    [[ ! -d "$candidate" ]] || fail "Release directory already exists"
    printf 'Signed release created at %s\n' "$bundle"
)

load() (
    umask 077
    local input=$1 public_key=$2 staging image expected actual
    staging=$(mktemp -d)
    trap 'rm -rf -- "$staging"' EXIT
    local file
    for file in "${payload[@]}" SHA256SUMS SHA256SUMS.sig; do
        [[ -f "$input/$file" && ! -L "$input/$file" ]] || fail "Missing or invalid release file: $file"
        cp -- "$input/$file" "$staging/$file"
    done
    verify "$staging" "$public_key"
    image=$(jq -er '.image' "$staging/release.json")
    expected=$(jq -er '.image_id' "$staging/release.json")
    if actual=$(docker image inspect --format '{{.Id}}' "$image" 2>/dev/null); then
        [[ "$actual" = "$expected" ]] || fail "Local release tag already refers to a different image: $image"
        return
    fi
    docker image load --input "$staging/image.tar"
    actual=$(docker image inspect --format '{{.Id}}' "$image")
    [[ "$actual" = "$expected" ]] || fail "Loaded image ID does not match the verified release"
)

case "${1:-}" in
    build)
        [[ $# = 4 ]] || usage
        build "$2" "$3" "$(realpath -- "$4")"
        ;;
    verify)
        [[ $# = 3 ]] || usage
        verify "$2" "$(realpath -- "$3")"
        ;;
    load)
        [[ $# = 3 ]] || usage
        load "$2" "$(realpath -- "$3")"
        ;;
    *) usage ;;
esac
