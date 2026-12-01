#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Check production Python, including the complete programs sent over SSH."""

from __future__ import annotations

import argparse
import ast
import importlib
from pathlib import Path
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
PAYLOADS: dict[str, tuple[str, ...]] = {
    "agent_rpc": ("_REMOTE_COMMON", "_PREFLIGHT", "_CALL_SCRIPT", "_STAGE_SCRIPT", "_STAGE_CONTROL"),
    "container_action_setup_remote": ("SCRIPT",),
    "host_backup_remote": ("SCRIPT",),
    "host_backup_transfer": ("STREAM_SCRIPT",),
    "hub_backup_remote": ("SCRIPT",),
    "hub_only_update": ("_INSTALLED_SCRIPT", "_VERIFY_CANDIDATE_SCRIPT", "_TIMER_HELPER_CHECK"),
    "local_commands_remote": ("SCRIPT",),
    "local_container_inventory": ("_SOURCE_PROBE",),
    "local_operations": ("_SOURCE_PROBE",),
    "nftables_dependency_remote": ("SCRIPT",),
    "promotion_remote": ("STAGE_SCRIPT", "ACTION_SCRIPT"),
    "public_web": ("_PUBLIC_SCRIPT",),
    "release_feed_remote": ("SCRIPT", "MUTATION_SCRIPT"),
    "remote_update": ("REMOTE_SCRIPT",),
    "server_status": ("STATUS_SCRIPT",),
    "service_setup_remote": ("SCRIPT",),
    "vpn_setup_remote": ("SCRIPT",),
}


def check_literal_annotations() -> None:
    """Reject new untyped functions hidden inside Python string fragments."""
    for path in sorted((ROOT / "sovagrid_connect").glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
                continue
            if "def " not in node.value:
                continue
            try:
                fragment = ast.parse(node.value)
            except SyntaxError:
                continue
            for function in ast.walk(fragment):
                if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                arguments = function.args.posonlyargs + function.args.args + function.args.kwonlyargs
                missing = [argument.arg for argument in arguments
                           if argument.arg not in ("self", "cls") and argument.annotation is None]
                missing.extend(argument.arg for argument in
                               (function.args.vararg, function.args.kwarg)
                               if argument is not None and argument.annotation is None)
                if function.returns is None or missing:
                    raise ValueError(f"{path.relative_to(ROOT)}:{node.lineno}: "
                                     f"untyped embedded function {function.name}")


def extract_payloads(directory: Path) -> list[Path]:
    """Import declarations only; the remote program strings are never executed."""
    check_literal_annotations()
    directory.mkdir(parents=True, exist_ok=True)
    sys.path.insert(0, str(ROOT))
    paths: list[Path] = []
    for module_name, names in PAYLOADS.items():
        module = importlib.import_module("sovagrid_connect." + module_name)
        for name in names:
            source = getattr(module, name)
            if not isinstance(source, str):
                raise ValueError(f"{module_name}.{name} is not a Python program")
            path = directory / ("embedded_" + module_name + "_" + name.strip("_").lower() + ".py")
            compile(source, str(path), "exec")
            path.write_text(source, encoding="utf-8")
            paths.append(path)
    return paths


def check(directory: Path, *, mypy: str | None, ruff: str | None) -> int:
    payloads = extract_payloads(directory)
    print(f"Checking production Python and {len(payloads)} embedded SSH programs", flush=True)
    mypy_command = [mypy] if mypy is not None else [sys.executable, "-m", "mypy"]
    ruff_command = [ruff] if ruff is not None else [sys.executable, "-m", "ruff"]
    sources = ["sovagrid_connect", "bundle", "tools"]
    remote_sources = [str(path) for path in payloads]
    commands = [mypy_command + ["--config-file", "pyproject.toml", "--platform", platform, *sources]
                for platform in ("darwin", "linux", "win32")]
    commands += [mypy_command + ["--config-file", "pyproject.toml", "--python-version", "3.10", "--platform", "linux", *remote_sources],
                 ruff_command + ["check", "--config", "pyproject.toml", *sources],
                 ruff_command + ["check", "--config", "pyproject.toml", "--select", "E9,F", *remote_sources]]
    for command in commands:
        result = subprocess.run(command, cwd=ROOT, check=False)
        if result.returncode:
            return result.returncode
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mypy", help="Use this mypy executable instead of python -m mypy")
    parser.add_argument("--ruff", help="Use this Ruff executable instead of python -m ruff")
    parser.add_argument("--extract-only", type=Path, help="Write the SSH programs here for inspection")
    args = parser.parse_args()
    if args.extract_only is not None:
        paths = extract_payloads(args.extract_only)
        print(f"Extracted {len(paths)} embedded SSH programs")
        return 0
    with tempfile.TemporaryDirectory(prefix="sovagrid-python-quality-") as temporary:
        return check(Path(temporary), mypy=args.mypy, ruff=args.ruff)


if __name__ == "__main__":
    raise SystemExit(main())
