# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Exercise editing and reopening a reverse route with the real Tk form."""

import os
import unittest

from sovagrid_connect.ssh_route import SSHJumpHost


GUI_TESTS = os.environ.get("SOVAGRID_GUI_TESTS") == "1"
if GUI_TESTS:
    import tkinter as tk

    from sovagrid_connect.ssh_route_dialog import SSHRouteDialog


class Theme:
    def style_window(self, _window):
        pass


@unittest.skipUnless(GUI_TESTS, "requires a real Tk display")
class SSHRouteDialogActualTk(unittest.TestCase):
    def test_preview_and_reopening_preserve_distinct_ssh_and_tunnel_ports(self):
        root = tk.Tk()
        root.withdraw()
        self.addCleanup(root.destroy)
        vps = SSHJumpHost("vps.example.com", "operator", 22)
        selected = []
        dialog = SSHRouteDialog(root, Theme(), (vps,), "home.internal", "22",
                                lambda *args: selected.append(args), guided=True)
        self.assertIn("vps.example.com:22 → home.internal:22", dialog.preview.get())
        self.assertEqual("", dialog.reverse_port.get())
        dialog.reverse.set(True)
        dialog.reverse_port.set("2222")
        self.assertIn("vps.example.com:22 → 127.0.0.1:2222", dialog.preview.get())
        self.assertEqual([], selected)
        dialog._apply()
        self.assertEqual([((vps,), 2222)], selected)
        reopened = SSHRouteDialog(root, Theme(), (vps,), "127.0.0.1", "2222",
                                  lambda *args: selected.append(args), guided=True)
        self.assertTrue(reopened.reverse.get())
        self.assertEqual("2222", reopened.reverse_port.get())
        self.assertIn("vps.example.com:22 → 127.0.0.1:2222", reopened.preview.get())
        reopened.window.destroy()
