# Changelog

## 0.3.1

Changes since [`v0.3.0`](https://github.com/soulsteads/soulsteads-agent-gateway/releases/tag/v0.3.0).

- Fix macOS package generation by including the locked upstream framework-crate notices with exact registry, revision and archive provenance. Preserve the full original license caveat and strict validation; Linux notice collection is unchanged.
- Allow explicit numeric-tag prerelease installation of a checksum-verified available platform archive. The default installer still selects the latest stable release; no unverified fallback or automatic service startup.
- Refresh Linux compatibility and first-run guidance and verified shared source projections.

This is a packaging and installer correction, not a change to workload authorization, external-action approval or provider access. Existing v0.3.0 prerelease downloads remain unchanged.

## 0.3.0

Changes since [`v0.2.0`](https://github.com/soulsteads/soulsteads-agent-gateway/releases/tag/v0.2.0).

- Add local first-owner enrollment, operator password changes, native `app` and user-service commands, and improved desktop sign-in/session recovery. Keep agent workload credentials distinct from operator accounts.
- Improve the operator console's key issuance/revocation, capacity reporting, receipt resolution and keyboard focus. Keep uncertain external-action receipts unresolved until evidence is confirmed.
- Add reviewed standalone settings storage and shared configuration controls, improve local service/default-path handling and build/package verification, and document the approved Agent Computer browser integration.
- Expand first-use, service, native package and operator documentation, including eight localized READMEs.
- Make the root Bash installer select the latest stable release by default, with exact published-version and explicit locked-source options. Verify the selected artifact and refuse to overwrite a differing installed executable.

Existing route policy, workload authorization and operator admission remain explicit. Test-only tenant metadata references do not enable production multiuser authority. Installation does not create routes, grant agent access, start a service, or provision provider credentials. Back up existing local configuration and state before upgrading and verify the exact release archive and installed version.

## 0.2.0

- Publish native archives for Linux x86-64 and ARM64, macOS Intel, and
  Apple Silicon.
- Build Debian packages for both Linux architectures and qualify the installed
  CLI on native runners.
- Include locked third-party notice files and corresponding MPL-covered source
  locations with each native package.
