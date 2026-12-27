# Pinned Platform source and generated components

[Platform source commit](https://github.com/soulsteads/soulsteads-platform/tree/ea2e08ec4a86508fa34d7a32b639c0ee8504b59a)
(`ea2e08ec4a86508fa34d7a32b639c0ee8504b59a`).

The fixed public gitlink is the reviewed source for the following generated
components. Only the ordinary generated files are consumed by product
builds and source packages.

- `python-release`: pure release build helper, not installed at runtime.
- `python-elf-projection`: pure parsed dependency/ABI-floor projection for the
  native Debian packaging script; architecture and SONAME policy remain local.
- `python-cargo-deps`: pure dependency graph selection for notice collection;
  target-filtered locked metadata and license/notice provenance remain local.
  The explicit post-capture ELF text bound is not a limit on native tool capture.
Platform is Apache-2.0; the product root LICENSE contains the same license
terms and root NOTICE includes upstream attribution verbatim. The Cargo
dependency graph is unchanged.

For a **fresh trusted Git checkout only**, check the exact reviewed
declaration and gitlink before initializing only the Platform submodule.
The canonical verifier is offline after that explicit HTTPS checkout.

```bash
bash scripts/verify-platform-source.sh
```

The script records the independently reviewed product manifest digest and
source commit. Already-initialized trusted checkouts may run its final
`verify-consumer`, checksum and consolidated legal checks without the
fresh-only preflight.
The verifier checks committed HEAD, index and actual bundle bytes; do not
bypass that source checkout gate on an unreviewed PR.

**Standalone source archives** deliberately do not contain the submodule
checkout and do not need Git or network access. Verify the committed
generated files with their independent checksum pin:

```bash
(cd vendor && shasum -a 256 -c soulsteads-platform.sha256)
```

When updating the source pin, regenerate the same selected component set
with the canonical exporter from that exact public revision, verify the
new independently reviewed manifest, update the gitlink and pin together
and retain the upstream attribution in the root NOTICE. Do not edit vendored components by
hand. Product-specific native builds, release/provenance, runtime and
integration checks remain mandatory. No dependency or registry release
is added and no product runtime downloads Platform.
