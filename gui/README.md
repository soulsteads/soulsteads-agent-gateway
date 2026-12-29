# Same-executable native desktop preview (Linux)

The standard `./build.sh` (or `./build.sh --headless`) and every existing release/container remain headless and do not require GTK or WebKit. The headless `soulsteads-agent-gateway app` prints the selected console URL and eligible private first-owner launcher; it never searches for a separate desktop helper. It does not start Gateway.

On a Linux graphical build host, use a pinned Rust 1.100 toolchain, Python 3, Git, a native C build environment, GTK 3, WebKitGTK 4.1 (2.40+), libsoup 3 and ordinary Tauri desktop development prerequisites. Use a clean tracked source checkout. Build the same primary executable name:

```bash
./build.sh --native-desktop --install-dir /absolute/install/bin
```

Configure and start the local Gateway console through its normal setup. Run the installed `soulsteads-agent-gateway app` in the graphical session or open the printed browser URL. The desktop window talks only to the selected local authenticated console. It does not start a service. No second Soulsteads executable, bundled browser or Node runtime is installed.

The GUI-only source stage uses immutable provisional Platform union `b52cc5b819d23e0af8194ae15b901fdd048addef` and independently verifies its source archive checksum. The separate GUI lock preserves every existing headless package version without updates or downgrades; root Cargo files are unchanged. This is a source-build preview, not a published release or macOS native support claim. Native macOS integration and actual package selection require separate qualification.

The root Bash installer continues to select existing official releases. It never infers GUI support from DISPLAY or silently installs OS dependencies.
