# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Jigokuraku01
# Additional author attribution terms: see ATTRIBUTION.md.
"""Platform identity must agree across fresh SSH, update and public records."""
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

from sovagrid_connect.agent_rpc import _PREFLIGHT
from sovagrid_connect.enrollment_protocol import ProtocolError, platform_label, validate_platform
from sovagrid_connect.installer import _CHECKS, _EXISTING_CHECKS
from sovagrid_connect.nftables_dependency_remote import SCRIPT as NFT_SCRIPT
from sovagrid_connect.remote_update import REMOTE_SCRIPT
from sovagrid_connect.server_status import STATUS_SCRIPT


SUPPORTED = (('ubuntu', '22.04'), ('ubuntu', '24.04'), ('ubuntu', '26.04'),
             ('debian', '12'), ('debian', '13'))
REFUSED = (('ubuntu', '12'), ('ubuntu', '20.04'), ('debian', '11'),
           ('debian', '14'), ('debian', '24.04'), ('linuxmint', '22.04'),
           ('ubuntu', ''), ('', '12'), (' debian', '12'), ('debian', '12 '),
           ('ubuntu:26.04 debian', '12'))


class LinuxPlatformTests(unittest.TestCase):
    def test_strict_legacy_and_explicit_identity_records(self):
        versions = {'python_version': '3.10', 'systemd_version': '247'}
        for distribution, version in SUPPORTED:
            record = dict(versions, distribution=distribution, version=version)
            self.assertEqual(validate_platform(record), record)
            self.assertEqual(platform_label(record), distribution.capitalize() + ' ' + version)
            if distribution == 'ubuntu':
                legacy = dict(versions, ubuntu_version=version)
                self.assertEqual(validate_platform(legacy), legacy)
        for distribution, version in REFUSED:
            with self.subTest(distribution=distribution, version=version), self.assertRaises(ProtocolError):
                validate_platform(dict(versions, distribution=distribution, version=version))
        good = dict(versions, distribution='debian', version='13')
        for bad in (dict(versions, ubuntu_version='12'), dict(good, extra='canary'),
                    dict(good, ubuntu_version='24.04'), dict(good, python_version='3.9.9'),
                    dict(good, systemd_version='246'), dict(good, python_version='3.10junk'),
                    dict(good, systemd_version='247junk')):
            with self.subTest(bad=bad), self.assertRaises(ProtocolError):
                validate_platform(bad)

    def test_fresh_ssh_probe_preserves_ubuntu_wire_and_identifies_debian(self):
        for distribution, version in SUPPORTED + REFUSED:
            child = mock.Mock(stdout=io.BytesIO(b'systemd 257 (257.1)\n'))
            child.poll.return_value = 0
            release = f'ID="{distribution}"\nVERSION_ID="{version}"\n'
            output = io.StringIO()
            with self.subTest(distribution=distribution, version=version), \
                    mock.patch('builtins.open', return_value=io.StringIO(release)), \
                    mock.patch('os.path.isdir', return_value=True), \
                    mock.patch('os.geteuid', return_value=0), \
                    mock.patch('platform.python_version', return_value='3.12.3'), \
                    mock.patch('subprocess.Popen', return_value=child), redirect_stdout(output):
                with self.assertRaises(SystemExit):
                    exec(compile(_PREFLIGHT, '<preflight>', 'exec'), {})
            result = json.loads(output.getvalue())
            self.assertEqual(result['ok'], (distribution, version) in SUPPORTED)
            if result['ok']:
                identity = {key: value for key, value in result.items()
                            if key not in ('protocol', 'ok', 'euid')}
                validate_platform(identity)
                self.assertEqual('ubuntu_version' in result, distribution == 'ubuntu')

    def test_status_uses_exact_os_pairs_before_offering_installation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'etc').mkdir()
            for distribution, version in SUPPORTED + REFUSED:
                (root / 'etc/os-release').write_text(f'ID="{distribution}"\nVERSION_ID="{version}"\n')
                result = subprocess.run([sys.executable, '-B', '-', directory], input=STATUS_SCRIPT,
                                        text=True, capture_output=True, timeout=5)
                self.assertEqual(result.returncode, 0, result.stderr)
                expected = 'missing' if (distribution, version) in SUPPORTED else 'unsupported'
                self.assertEqual(result.stdout.strip(), 'SG_STATUS_V1:' + expected)

    @unittest.skipIf(os.name == 'nt', 'remote shell preflight requires Bash')
    def test_first_and_existing_install_shell_gates(self):
        with tempfile.TemporaryDirectory() as directory:
            release = Path(directory) / 'os-release'
            for script in (_CHECKS.split('for path in /opt')[0], _EXISTING_CHECKS.split('source_root=')[0]):
                command = 'id() { printf "0\\n"; };\n' + script.replace('/etc/os-release', str(release))
                for distribution, version in SUPPORTED + REFUSED:
                    release.write_text(f'ID="{distribution}"\nVERSION_ID="{version}"\n')
                    result = subprocess.run(['bash', '-c', command], text=True, capture_output=True, timeout=5)
                    self.assertEqual(result.returncode == 0, (distribution, version) in SUPPORTED,
                                     (distribution, version, result.stdout, result.stderr))

    @unittest.skipIf(os.name == 'nt', 'remote shell preflight requires Bash')
    def test_shell_gates_do_not_inherit_missing_release_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            release = Path(directory) / 'os-release'
            environment = dict(os.environ, ID='ubuntu', VERSION_ID='24.04')
            for script in (_CHECKS.split('for path in /opt')[0], _EXISTING_CHECKS.split('source_root=')[0]):
                command = 'id() { printf "0\\n"; };\n' + script.replace('/etc/os-release', str(release))
                for content, allowed in (('ID=ubuntu\n', False), ('VERSION_ID="24.04"\n', False),
                                         ('ID=debian\nVERSION_ID="13"\n', True)):
                    release.write_text(content)
                    result = subprocess.run(['bash', '-c', command], env=environment,
                                            text=True, capture_output=True, timeout=5)
                    self.assertEqual(result.returncode == 0, allowed,
                                     (content, result.stdout, result.stderr))
                    if not allowed:
                        self.assertEqual(result.stdout.strip(), 'SG_INSTALL_REFUSE:UBUNTU')

    def test_update_gate_rejects_unknown_versions_before_source_inspection(self):
        code = {'__name__': 'fixture'}
        exec(compile(REMOTE_SCRIPT, '<updater>', 'exec'), code)
        with tempfile.TemporaryDirectory() as directory, mock.patch('os.geteuid', return_value=0):
            root = Path(directory)
            (root / 'etc').mkdir()
            code['ROOT'] = root
            for distribution, version in SUPPORTED + REFUSED:
                (root / 'etc/os-release').write_text(f'ID="{distribution}"\nVERSION_ID="{version}"\n')
                with redirect_stdout(io.StringIO()), self.assertRaises(code['UpdateFailure']) as caught:
                    code['inspect_state']()
                expected = 'ACTIVE' if (distribution, version) in SUPPORTED else 'HOST'
                self.assertIn(expected, str(caught.exception))

    def test_nftables_release_keeps_legacy_identity_and_rejects_unknown_pairs(self):
        code = NFT_SCRIPT.split('\ntry:\n    need(len(sys.argv)')[0]
        namespace = {}
        exec(compile(code, '<nftables>', 'exec'), namespace)
        for distribution, version in SUPPORTED + REFUSED:
            with mock.patch.object(Path, 'read_text', return_value=f'ID="{distribution}"\nVERSION_ID="{version}"\n'):
                if (distribution, version) in SUPPORTED:
                    identity = namespace['release']()
                    expected = ({'ubuntu_version': version} if distribution == 'ubuntu' else
                                {'distribution': distribution, 'version': version})
                    self.assertEqual(identity, expected)
                else:
                    with self.assertRaises(namespace['Refused']):
                        namespace['release']()


if __name__ == '__main__':
    unittest.main()
