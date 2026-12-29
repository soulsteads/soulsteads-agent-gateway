"""Prepare the GUI-only Gateway manifest and dispatch in a private stage."""
from pathlib import Path
import shutil
import sys

root = Path(sys.argv[1])
manifest = root / "Cargo.toml"
text = manifest.read_text()
marker = "[dependencies]\n"
if text.count(marker) != 1 or "[features]" in text:
    raise SystemExit("Gateway manifest changed; review the GUI overlay and lock.")
text = text.replace(
    marker,
    '[features]\nnative-desktop = ["dep:soulsteads-platform-desktop-preview"]\n\n' + marker,
)
text += (
    '\n[target.\'cfg(target_os = "linux")\'.dependencies]\n'
    'soulsteads-platform-desktop-preview = { path = "../platform/desktop", optional = true, features = ["product-app"] }\n'
)
manifest.write_text(text)
shutil.copyfile(root / "gui" / "Cargo.lock", root / "Cargo.lock")
shutil.copyfile(root / "gui" / "desktop_dispatch.rs", root / "src" / "desktop_dispatch.rs")
