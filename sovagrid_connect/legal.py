# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Local legal documents are bundled with installed and frozen clients."""

from importlib.resources import files
from importlib.abc import Traversable

ATTRIBUTION = "SovaGrid — Copyright (C) 2026 Jigokuraku01"
SOURCE_URL = "https://github.com/sovagrid/sovagrid-connect"


def document(name: str) -> str:
    if name not in {"LICENSE", "ATTRIBUTION.md", "NOTICE"}:
        raise ValueError("Unknown legal document")
    return files("sovagrid_connect").joinpath("legal").joinpath(name).read_text(encoding="utf-8")


def third_party_documents() -> tuple[str, ...]:
    """List the notices shipped with this installation, including CI additions."""
    root = files("sovagrid_connect").joinpath("legal").joinpath("third-party")
    result: list[str] = []

    def visit(directory: Traversable, prefix: str = "") -> None:
        for entry in directory.iterdir():
            name = f"{prefix}{entry.name}"
            if entry.is_dir():
                visit(entry, f"{name}/")
            elif entry.is_file():
                result.append(name)

    visit(root)
    return tuple(sorted(result, key=lambda name: (name != "INDEX.md", name.casefold())))


def third_party_document(name: str) -> str:
    """Read only a bundled notice selected from the resource inventory."""
    if name not in third_party_documents():
        raise ValueError("Unknown third-party legal document")
    entry = files("sovagrid_connect").joinpath("legal").joinpath("third-party")
    for part in name.split("/"):
        entry = entry.joinpath(part)
    return entry.read_text(encoding="utf-8")
