#!/usr/bin/env python3
"""Verify the consolidated legal files against the reviewed Platform checkout."""
from hashlib import sha256
from pathlib import Path


ROOT_LICENSE_SHA256 = "6dde69982d4f0740bc73f6aa9929940cc0b97efd74f610fadb4fabfe262fcf4a"
TERMS_END = b"   END OF TERMS AND CONDITIONS\n"


def regular(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError("Expected regular Platform attribution files")
    return path.read_bytes()


def verify(root):
    license_text = regular(root / "LICENSE")
    upstream = regular(root / "platform/LICENSE")
    if (license_text.count(TERMS_END) != 1 or upstream.count(TERMS_END) != 1
            or license_text.partition(TERMS_END)[:2] != upstream.partition(TERMS_END)[:2]
            or sha256(license_text).hexdigest() != ROOT_LICENSE_SHA256):
        raise ValueError("Root Apache terms or reviewed product attribution changed")
    upstream_notice = regular(root / "platform/NOTICE")
    if not upstream_notice or regular(root / "NOTICE").count(upstream_notice) != 1:
        raise ValueError("Root NOTICE must retain the complete Platform attribution once")
    for path in (root / "vendor").iterdir():
        if path.name.casefold() in {"soulsteads-platform.license", "soulsteads-platform.notice"}:
            raise ValueError("Separate Platform legal copy is redundant")


if __name__ == "__main__":
    verify(Path(__file__).resolve().parents[1])
