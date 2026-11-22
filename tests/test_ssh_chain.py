# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
from __future__ import annotations

from dataclasses import asdict
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from sovagrid_connect.agent_enrollment import EnrollmentError, _connection
from sovagrid_connect.auto_update import target_id
from sovagrid_connect.ssh_route import (MAX_SSH_HOPS, ChainedConnectionOptions, ConnectionOptions,
                                        SSHJumpHost, connection_with_ssh_hops, _ssh_config)
from sovagrid_connect.enrollment_journal import CONNECTION_FIELDS


class SSHChainTests(unittest.TestCase):
    def setUp(self) -> None:
        self.target = ConnectionOptions("127.0.0.1", "operator", 22022)
        self.hop1 = SSHJumpHost("first.example", "user1", 2222)
        self.hop2 = SSHJumpHost("second.internal", "user2", 2223)

    def test_legacy_format_is_unchanged_and_cannot_truncate_a_chain(self) -> None:
        for hops in ((), (self.hop1,)):
            legacy = connection_with_ssh_hops(self.target, hops).validated()
            self.assertEqual(legacy.ssh_hops, hops)
            self.assertEqual(set(asdict(legacy)), {*CONNECTION_FIELDS, "ssh_executable"})
            self.assertEqual(set(_connection(legacy)), CONNECTION_FIELDS)
        chain = connection_with_ssh_hops(self.target, (self.hop1, self.hop2))
        with self.assertRaisesRegex(EnrollmentError, "только один SSH-переход"):
            _connection(chain)

    def test_route_approval_digest_includes_every_hop_in_order(self) -> None:
        def digest(*hops: SSHJumpHost) -> str:
            return target_id(connection_with_ssh_hops(self.target, hops))

        first = digest(self.hop1, self.hop2)
        self.assertNotEqual(first, digest(self.hop1))
        self.assertNotEqual(first, digest(self.hop2, self.hop1))
        self.assertNotEqual(first, digest(self.hop1, SSHJumpHost(self.hop2.host, self.hop2.user, 22)))

    def test_rejects_ambiguous_or_oversize_chains(self) -> None:
        with self.assertRaisesRegex(ValueError, "legacy jump fields"):
            ChainedConnectionOptions(self.target.host, self.target.user, jump_host="old.example",
                                     hops=(self.hop1, self.hop2)).validated()
        with self.assertRaisesRegex(ValueError, str(MAX_SSH_HOPS)):
            connection_with_ssh_hops(self.target, (self.hop1,) * (MAX_SSH_HOPS + 1)).validated()
        with self.assertRaisesRegex(ValueError, "SSH hop 2 port"):
            connection_with_ssh_hops(self.target, (self.hop1, SSHJumpHost("example.org", "other", 0))).validated()

    @unittest.skipUnless(shutil.which("ssh"), "requires local OpenSSH client")
    def test_openssh_resolves_each_endpoint_with_its_own_key_and_trust(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key = root / "second key"
            key.touch()
            second = SSHJumpHost(self.hop2.host, self.hop2.user, self.hop2.port, str(key), "explicit-second")
            route = connection_with_ssh_hops(self.target, (self.hop1, second)).validated()
            config = root / "config"
            config.write_text(_ssh_config(route, batch_mode=True), encoding="utf-8")

            def options(alias: str) -> dict[str, str]:
                result = subprocess.run(["ssh", "-G", "-F", str(config), alias], check=True,
                                        capture_output=True, text=True, timeout=5)
                return dict(line.split(" ", 1) for line in result.stdout.splitlines() if " " in line)

            entry = options("sovagrid-jump-1")
            relay = options("sovagrid-jump-2")
            target = options("sovagrid-target")
            self.assertEqual(entry["hostname"], self.hop1.host)
            self.assertEqual(relay["hostname"], self.hop2.host)
            self.assertEqual(relay["identityfile"], key.resolve().as_posix())
            self.assertEqual(relay["hostkeyalias"], "explicit-second")
            self.assertEqual(target["proxyjump"], "sovagrid-jump-1,sovagrid-jump-2")
            for node in (entry, relay, target):
                self.assertIn(node["stricthostkeychecking"], {"yes", "true"})
                self.assertIn(node["forwardagent"], {"no", "false"})
            next_route = connection_with_ssh_hops(self.target, (second, self.hop1)).validated()
            config.write_text(_ssh_config(next_route, batch_mode=True), encoding="utf-8")
            self.assertNotEqual(target["hostkeyalias"], options("sovagrid-target")["hostkeyalias"])
