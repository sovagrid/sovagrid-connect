# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Starter archives must use the same static SHA-256 as the GUI downloader."""

from __future__ import annotations

import ast
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from tools.build_starter_kits import approved_release_pins
from sovagrid_connect.server_bundle_download import PUBLISHED_SERVER_SOURCE_SHA256


HASH = "a" * 64
OTHER = "b" * 64
IMPORT = "from .server_bundle_download import PUBLISHED_SERVER_SOURCE_SHA256, downloaded_server_bundle\n"
PINS = (
    f'_APPROVED_PROMOTION_BUNDLE_SHA256 = "{HASH}"\n'
    f'_APPROVED_HUB_ONLY_UPDATE_BUNDLE_SHA256 = "{HASH}"\n'
    f'_APPROVED_LOCAL_OPERATIONS_MANIFEST_SHA256 = "{OTHER}"\n'
)


class StarterPinTests(unittest.TestCase):
    def fixture(self, gui: str, downloader: str | None = None) -> tuple[TemporaryDirectory, Path]:
        temporary = TemporaryDirectory(prefix="sg-starter-pins-")
        package = Path(temporary.name) / "sovagrid_connect"
        package.mkdir()
        (package / "gui.py").write_text(gui, encoding="utf-8")
        (package / "server_bundle_download.py").write_text(
            downloader or f'PUBLISHED_SERVER_SOURCE_SHA256 = "{HASH}"\n', encoding="utf-8")
        return temporary, Path(temporary.name)

    def test_current_gui_uses_downloader_literal(self) -> None:
        pins = approved_release_pins()
        self.assertEqual(pins["_APPROVED_SERVER_SOURCE_SHA256"],
                         PUBLISHED_SERVER_SOURCE_SHA256)
        self.assertEqual(pins["_APPROVED_PROMOTION_BUNDLE_SHA256"],
                         PUBLISHED_SERVER_SOURCE_SHA256)
        self.assertEqual(pins["_APPROVED_HUB_ONLY_UPDATE_BUNDLE_SHA256"],
                         PUBLISHED_SERVER_SOURCE_SHA256)
        self.assertEqual(pins["_APPROVED_LOCAL_OPERATIONS_MANIFEST_SHA256"],
                         "a0eaaf1196917dbfa8178d99b7f1bf3f171eb4d5dad9a83997062b70100328a4")

    def test_starter_and_older_manifests_remain_in_runtime_allowlists(self) -> None:
        source = Path(__file__).resolve().parents[1] / "sovagrid_connect/gui.py"
        module = ast.parse(source.read_text(encoding="utf-8"))
        assignments = [node for node in module.body if isinstance(node, ast.AnnAssign) and
                       isinstance(node.target, ast.Name) and
                       node.target.id in {"_APPROVED_ADVANCED_MANIFEST_SHA256S",
                                          "_APPROVED_RELEASE_FEED_MANIFEST_SHA256S"}]
        self.assertEqual(len(assignments), 2)
        expected = (
            "f6d3b246d29661ffac4975f78dbc3a5481405b47e23826ea30a388e41f2b1280",
            "c57e46f652fcf8d3cf2ddd9e10957dedfe56e7709ccffabdd5081bb60a12e286",
            "ec6f567b0292916dd3f104f1441451708a955b79d02ef91f82237a8cf8603f1f",
            "94c0405382866d24f8b685a7df09c962a4e5f32cf2b5c9dd7b41f3644ea0cfbd",
            "8576ddc2ac072e2b90c44bd57b86a2a9917e4d6b88470826e96e3304b2ad3618",
            "b82237e09075504b672d53e0f9b00f01b6ee7df7870cc7d159a64ea611483fc1",
            "1aee10042ed6d45a1ccc3c194af280b08653627f289ae0a9e7943e09e9a41532",
            "a4b6d3073b8f0ef61b8fad47a61ebdd5441abeee92a39f05dd43082463c8e860",
            approved_release_pins()["_APPROVED_LOCAL_OPERATIONS_MANIFEST_SHA256"],
        )
        for assignment in assignments:
            with self.subTest(allowlist=assignment.target.id):
                self.assertEqual(ast.literal_eval(assignment.value), expected)

    def test_exact_imported_alias_resolves_without_running_gui(self) -> None:
        gui = IMPORT + "_APPROVED_SERVER_SOURCE_SHA256 = PUBLISHED_SERVER_SOURCE_SHA256\n" + PINS
        temporary, root = self.fixture(gui)
        with temporary:
            pins = approved_release_pins(source_root=root)
        self.assertEqual(pins["_APPROVED_SERVER_SOURCE_SHA256"], HASH)
        self.assertEqual(pins["_APPROVED_LOCAL_OPERATIONS_MANIFEST_SHA256"], OTHER)

    def test_untrusted_binding_and_expression_are_rejected(self) -> None:
        cases = (
            "from .other import PUBLISHED_SERVER_SOURCE_SHA256\n"
            "_APPROVED_SERVER_SOURCE_SHA256 = PUBLISHED_SERVER_SOURCE_SHA256\n" + PINS,
            IMPORT + f'PUBLISHED_SERVER_SOURCE_SHA256 = "{OTHER}"\n'
            "_APPROVED_SERVER_SOURCE_SHA256 = PUBLISHED_SERVER_SOURCE_SHA256\n" + PINS,
            IMPORT + f'(PUBLISHED_SERVER_SOURCE_SHA256 := "{OTHER}")\n'
            "_APPROVED_SERVER_SOURCE_SHA256 = PUBLISHED_SERVER_SOURCE_SHA256\n" + PINS,
            IMPORT + "_APPROVED_SERVER_SOURCE_SHA256 = PUBLISHED_SERVER_SOURCE_SHA256 + ''\n" + PINS,
            "def unused():\n    from .server_bundle_download import PUBLISHED_SERVER_SOURCE_SHA256\n"
            "_APPROVED_SERVER_SOURCE_SHA256 = PUBLISHED_SERVER_SOURCE_SHA256\n" + PINS,
        )
        for gui in cases:
            with self.subTest(gui=gui.splitlines()[0]):
                temporary, root = self.fixture(gui)
                with temporary, self.assertRaises(RuntimeError):
                    approved_release_pins(source_root=root)

    def test_computed_or_duplicate_downloader_pin_is_rejected(self) -> None:
        gui = IMPORT + "_APPROVED_SERVER_SOURCE_SHA256 = PUBLISHED_SERVER_SOURCE_SHA256\n" + PINS
        for downloader in (
            'PUBLISHED_SERVER_SOURCE_SHA256 = "a" * 64\n',
            f'PUBLISHED_SERVER_SOURCE_SHA256 = "{HASH}"\n'
            f'PUBLISHED_SERVER_SOURCE_SHA256 = "{OTHER}"\n',
            f'PUBLISHED_SERVER_SOURCE_SHA256 = "{HASH}"\n'
            f'if True:\n    PUBLISHED_SERVER_SOURCE_SHA256 = "{OTHER}"\n',
        ):
            with self.subTest(downloader=downloader):
                temporary, root = self.fixture(gui, downloader)
                with temporary, self.assertRaises(RuntimeError):
                    approved_release_pins(source_root=root)

    def test_literal_gui_pin_still_works_without_import(self) -> None:
        gui = f'_APPROVED_SERVER_SOURCE_SHA256 = "{HASH}"\n' + PINS
        temporary, root = self.fixture(gui, 'PUBLISHED_SERVER_SOURCE_SHA256 = untrusted_call()\n')
        with temporary:
            pins = approved_release_pins(source_root=root)
        self.assertEqual(pins["_APPROVED_SERVER_SOURCE_SHA256"], HASH)


if __name__ == "__main__":
    unittest.main()
