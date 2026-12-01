# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Admission depends on actual Linux capabilities; OS metadata is display only."""
import io
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest import mock

from sovagrid_connect.agent_rpc import _PREFLIGHT
from sovagrid_connect.enrollment_protocol import ProtocolError, platform_label, validate_platform
from sovagrid_connect.installer import _CHECKS, _EXISTING_CHECKS
from sovagrid_connect.nftables_dependency_remote import SCRIPT as NFT_SCRIPT
from sovagrid_connect.remote_update import REMOTE_SCRIPT
from sovagrid_connect.server_status import STATUS_SCRIPT

METADATA = (('ubuntu', '20.04'), ('ubuntu', '99.04'), ('debian', '12'), ('debian', '13'),
            ('fedora', '44'), ('arch', 'rolling'), ('opensuse-tumbleweed', '20261101'),
            ('custom-derivative', '1.2+build'), ('linux', 'unknown'))


def capability_command(argv, **kwargs):
    if argv[0] == '/usr/bin/python3': return SimpleNamespace(returncode=0, stdout=b'')
    if 'is-system-running' in argv: return SimpleNamespace(returncode=1, stdout=b'degraded\n')
    return SimpleNamespace(returncode=0, stdout=b'257.7-1\n')


class LinuxPlatformTests(unittest.TestCase):
    def test_strict_records_accept_safe_metadata_without_os_version_admission(self):
        runtime = {'python_version': '3.10', 'systemd_version': '247'}
        for distribution, version in METADATA:
            record = dict(runtime, distribution=distribution, version=version)
            self.assertEqual(validate_platform(record), record)
            self.assertIn(version, platform_label(record))
        for version in ('12', '20.04', '99.04', 'unknown'):
            self.assertEqual(validate_platform(dict(runtime, ubuntu_version=version))['ubuntu_version'], version)
        good = dict(runtime, distribution='fedora', version='44')
        for bad in (dict(good, extra='canary'), dict(good, ubuntu_version='24.04'),
                    dict(good, python_version='3.9.9'), dict(good, systemd_version='246'),
                    dict(good, distribution=True), dict(good, version=True),
                    dict(good, distribution='Fedora'), dict(good, distribution='a b'),
                    dict(good, distribution='a'*65), dict(good, version='../x'),
                    dict(good, version=''), dict(good, version='é'),
                    dict(good, python_version='3.10junk'), dict(good, systemd_version='247junk')):
            with self.subTest(bad=bad), self.assertRaises(ProtocolError): validate_platform(bad)

    def preflight(self, metadata, *, version=b'257.7-1\n', state=b'degraded\n', platform='linux', python=(3, 11), directories=True):
        child = mock.Mock(stdout=io.BytesIO(version))
        child.poll.return_value = 0
        child.wait.return_value = 0
        output = io.StringIO()
        def read(*args, **kwargs):
            if metadata is None: raise FileNotFoundError()
            return io.StringIO(metadata)
        with mock.patch('builtins.open', side_effect=read), mock.patch('os.path.isdir', return_value=directories), \
                mock.patch('sys.platform', platform), mock.patch('sys.version_info', python), \
                mock.patch('os.geteuid', return_value=0), mock.patch('platform.python_version', return_value='3.11.9'), \
                mock.patch('subprocess.Popen', return_value=child), \
                mock.patch('subprocess.run', return_value=SimpleNamespace(returncode=1, stdout=state)), redirect_stdout(output):
            with self.assertRaises(SystemExit): exec(compile(_PREFLIGHT, '<preflight>', 'exec'), {})
        return json.loads(output.getvalue())

    def test_ssh_probe_ignores_distribution_and_optional_release_metadata(self):
        for distribution, version in METADATA:
            reply = self.preflight(f'ID={distribution}\nVERSION_ID="{version}"\n')
            self.assertTrue(reply['ok'], reply)
            self.assertEqual('ubuntu_version' in reply, distribution == 'ubuntu')
        for raw, identity in ((None, ('linux', 'unknown')), ('ID=arch\n', ('arch', 'rolling')),
                              ('ID="../bad"\nVERSION_ID="bad value"\n', ('linux', 'unknown'))):
            reply = self.preflight(raw)
            self.assertTrue(reply['ok'], reply)
            self.assertEqual((reply['distribution'], reply['version']), identity)

    def test_ssh_probe_refuses_missing_capabilities(self):
        for options in ({'version': b'246\n'}, {'version': b'garbage\n'}, {'state': b'offline\n'},
                        {'platform': 'darwin'}, {'python': (3, 9)}, {'directories': False}):
            with self.subTest(options=options): self.assertFalse(self.preflight('ID=fedora\n', **options)['ok'])

    def test_status_and_update_gate_ignore_release_metadata_and_require_manager(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'proc/self').mkdir(parents=True)
            (root / 'run/systemd/system').mkdir(parents=True)
            (root / 'etc').mkdir()
            namespace = {'__name__': 'fixture'}
            exec(compile(REMOTE_SCRIPT, '<updater>', 'exec'), namespace)
            namespace['ROOT'] = root
            for metadata in (None, 'ID=fedora\nVERSION_ID=44\n', 'ID=arch\n', 'ID=unknown\n'):
                if metadata is not None: (root / 'etc/os-release').write_text(metadata)
                with mock.patch('sys.platform', 'linux'), mock.patch('sys.version_info', (3, 11)), \
                        mock.patch('os.geteuid', return_value=0), \
                        mock.patch('subprocess.run', side_effect=capability_command):
                    output = io.StringIO()
                    with mock.patch('sys.argv', ['probe', directory]), redirect_stdout(output), self.assertRaises(SystemExit):
                        exec(compile(STATUS_SCRIPT, '<status>', 'exec'), {})
                    self.assertEqual(output.getvalue().strip(), 'SG_STATUS_V1:missing')
                    with redirect_stdout(io.StringIO()), self.assertRaises(namespace['UpdateFailure']) as caught:
                        namespace['inspect_state']()
                    self.assertEqual(str(caught.exception), 'ACTIVE')
            (root / 'run/systemd/system').rmdir()
            with mock.patch('sys.platform', 'linux'), mock.patch('os.geteuid', return_value=0), redirect_stdout(io.StringIO()):
                self.assertFalse(namespace['runtime_supported']())

    @unittest.skipIf(os.name == 'nt', 'Bash host gates require POSIX')
    def test_shell_gates_use_capabilities_without_release_or_ambient_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'proc/self').mkdir(parents=True)
            (root / 'run/systemd/system').mkdir(parents=True)
            systemctl = root / 'systemctl'
            systemctl.write_text('#!/bin/sh\nif [ "$1" = show ]; then printf "%s\\n" "$FIXTURE_SYSTEMD"; else printf "%s\\n" "$FIXTURE_STATE"; fi\n')
            systemctl.chmod(0o700)
            # Run the real gate expression with a simulated target Python. The
            # desktop interpreter may legitimately be the supported Python 3.9.
            target_python = root / 'target-python'
            code = ("import sys; arguments=sys.argv[1:]; index=arguments.index('-c'); "
                    "source=arguments[index+1]; sys.argv=['-c', *arguments[index+2:]]; "
                    "sys.version_info=tuple(map(int, __import__('os').environ['FIXTURE_PYTHON'].split('.'))); "
                    "exec(source)")
            target_python.write_text('#!/bin/sh\nexec ' + shlex.quote(sys.executable)
                                     + ' -B -I -c ' + shlex.quote(code) + ' "$@"\n')
            target_python.chmod(0o700)
            for script in (_CHECKS.split('for path in /opt')[0], _EXISTING_CHECKS.split('source_root=')[0]):
                self.assertNotIn('os-release', script)
                command = ('id() { printf "0\\n"; }; uname() { printf "Linux\\n"; };\n' + script
                           .replace('/proc/self', str(root / 'proc/self')).replace('/run/systemd/system', str(root / 'run/systemd/system'))
                           .replace('/usr/bin/python3', shlex.quote(str(target_python))).replace('/usr/bin/systemctl', shlex.quote(str(systemctl))))
                for version, state, accepted in (('257.7-1', 'running', True), ('247', 'degraded', True),
                                                  ('246', 'running', False), ('257', 'offline', False)):
                    environment = dict(os.environ, ID='unsupported', VERSION_ID='bad', FIXTURE_SYSTEMD=version, FIXTURE_STATE=state, FIXTURE_PYTHON='3.11')
                    result = subprocess.run(['bash', '-c', command], env=environment, text=True, capture_output=True, timeout=5)
                    self.assertEqual(result.returncode == 0, accepted, (version, state, result.stdout, result.stderr))
                environment.update(FIXTURE_SYSTEMD='257', FIXTURE_STATE='running', FIXTURE_PYTHON='3.9')
                result = subprocess.run(['bash', '-c', command], env=environment,
                                        text=True, capture_output=True, timeout=5)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('SG_INSTALL_REFUSE:UBUNTU', result.stdout)

    def test_nftables_metadata_is_optional_and_package_manager_is_not_admission(self):
        namespace = {}
        exec(compile(NFT_SCRIPT.split('\ntry:\n    need(len(sys.argv)')[0], '<nftables>', 'exec'), namespace)
        for raw, expected in (('ID=fedora\nVERSION_ID=44\n', {'distribution': 'fedora', 'version': '44'}),
                              ('ID=arch\n', {'distribution': 'arch', 'version': 'rolling'})):
            with mock.patch.object(Path, 'read_text', return_value=raw): self.assertEqual(namespace['release'](), expected)
        with mock.patch.object(Path, 'read_text', side_effect=FileNotFoundError):
            self.assertEqual(namespace['release'](), {'distribution': 'linux', 'version': 'unknown'})
        namespace['runtime'] = lambda: None
        namespace['executable'] = lambda name: None
        namespace['release'] = lambda: {'distribution': 'fedora', 'version': '44'}
        calls = []
        def command(argv, timeout):
            calls.append(argv)
            output = b'nftables v1.0.9\n' if '--version' in argv else b'disabled\n' if 'is-enabled' in argv else b'inactive\n'
            return SimpleNamespace(returncode=0, stdout=output)
        namespace['run'] = command
        for installed_nft in ('/usr/sbin/nft', '/usr/bin/nft'):
            calls.clear()
            with self.subTest(installed_nft=installed_nft), \
                    mock.patch('sys.platform', 'linux'), mock.patch('os.geteuid', return_value=0), \
                    mock.patch.object(Path, 'is_file', return_value=False), \
                    mock.patch.object(Path, 'exists', autospec=True, side_effect=lambda path: str(path) == installed_nft):
                status = namespace['status']()
                self.assertEqual(namespace['install'](status['state_revision']), status)
            self.assertEqual(status['package'], 'installed')
            self.assertIn([installed_nft, '--version'], calls)
            self.assertTrue(all(argv in ([installed_nft, '--version'],
                                         [namespace['SYSTEMCTL'], 'is-enabled', 'nftables.service'],
                                         [namespace['SYSTEMCTL'], 'is-active', 'nftables.service']) for argv in calls))


if __name__ == '__main__': unittest.main()
