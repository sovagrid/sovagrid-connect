# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""PyInstaller entry point for the private OpenSSH askpass executable."""

from sovagrid_connect.askpass import main


if __name__ == "__main__":
    raise SystemExit(main())
