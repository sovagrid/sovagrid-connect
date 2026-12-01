# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Fixed dependency helper for capable Linux hosts; never invokes nft or systemctl mutations."""

SCRIPT = r'''from __future__ import annotations
from collections.abc import Sequence
from typing import TypedDict

class Identity(TypedDict, total=False):
    ubuntu_version: str
    distribution: str
    version: str

class Snapshot(Identity):
    package: str
    nft_version: str | None
    service_enabled: str
    service_active: str

class NftState(Snapshot):
    protocol: int
    state_revision: str

import hashlib, json, os, pathlib, re, stat, subprocess, sys

SHA = re.compile(r'[0-9a-f]{64}\Z')
SOVAGRID_MIN_PYTHON = '3.10'
SOVAGRID_MIN_SYSTEMD = '247'
APT = '/usr/bin/apt-get'
DPKG = '/usr/bin/dpkg-query'
SYSTEMCTL = '/usr/bin/systemctl'
NFT = '/usr/sbin/nft'
ENV = {'DEBIAN_FRONTEND': 'noninteractive', 'APT_LISTCHANGES_FRONTEND': 'none',
       'LC_ALL': 'C', 'PATH': '/usr/sbin:/usr/bin:/sbin:/bin'}

class Refused(Exception):
    pass

def need(condition: object, code: str) -> None:
    if not condition:
        raise Refused(code)

def run(argv: Sequence[str], timeout: float) -> subprocess.CompletedProcess[bytes]:
    try:
        return subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, timeout=timeout, check=False,
                              env=ENV)
    except (OSError, subprocess.TimeoutExpired):
        raise Refused('TOOL_UNAVAILABLE')

def executable(path: str) -> None:
    info = pathlib.Path(path).lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and
         not info.st_mode & 0o022 and info.st_mode & 0o111, 'UNSAFE_TOOL')

def service_state(action: str) -> str:
    result = run([SYSTEMCTL, action, 'nftables.service'], 8)
    text = result.stdout.decode('ascii', errors='replace').strip()
    need(len(text) <= 32, 'SYSTEMD_UNKNOWN')
    if action == 'is-enabled':
        need(text in ('disabled', 'not-found', 'masked', 'enabled', 'static'), 'SYSTEMD_UNKNOWN')
    else:
        need(text in ('inactive', 'not-found', 'unknown', 'active', 'failed'), 'SYSTEMD_UNKNOWN')
    return text

def release() -> Identity:
    values = {}
    for name in ('/usr/lib/os-release', '/etc/os-release'):
        try:
            raw = pathlib.Path(name).read_text(encoding='utf-8')
            if len(raw) > 8192: continue
        except (OSError, UnicodeError): continue
        values = {key: value for line in raw.splitlines()
                  if '=' in line and not line.startswith('#')
                  for key, value in [line.split('=', 1)]}
        break
    os_id = values.get('ID', 'linux').strip('"\'')
    if re.fullmatch(r'[a-z0-9][a-z0-9._-]{0,63}', os_id) is None: os_id = 'linux'
    version = values.get('VERSION_ID', 'rolling' if os_id == 'arch' else 'unknown').strip('"\'')
    if re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._+-]{0,63}', version) is None: version = 'unknown'
    return ({'ubuntu_version': version} if os_id == 'ubuntu' else
            {'distribution': os_id, 'version': version})

def runtime() -> None:
    need(sys.platform == 'linux' and sys.version_info >= tuple(map(int, SOVAGRID_MIN_PYTHON.split('.')))
         and pathlib.Path('/proc/self').is_dir() and pathlib.Path('/run/systemd/system').is_dir(), 'UNSUPPORTED_OS')
    version = run([SYSTEMCTL, 'show', '--property=Version', '--value'], 10)
    match = re.match(rb'([0-9]+)', version.stdout[:256])
    active = run([SYSTEMCTL, 'is-system-running'], 10)
    need(version.returncode == 0 and match is not None and int(match.group(1)) >= int(SOVAGRID_MIN_SYSTEMD)
         and active.returncode in (0, 1) and active.stdout.strip() in (b'running', b'degraded'), 'UNSUPPORTED_OS')

def status() -> NftState:
    need(os.geteuid() == 0 and sys.platform == 'linux', 'ROOT_REQUIRED')
    executable(SYSTEMCTL)
    runtime()
    identity = release()
    package_state = 'absent'
    if pathlib.Path(DPKG).is_file() and pathlib.Path(APT).is_file():
        executable(DPKG)
        package = run([DPKG, '-W', '-f=${db:Status-Status}', 'nftables'], 10)
        if package.returncode == 1 and not package.stdout:
            package_state = 'absent'
        else:
            need(package.returncode == 0, 'PACKAGE_UNKNOWN')
            package_state = package.stdout.decode('ascii', errors='replace').strip()
            need(package_state in ('installed', 'not-installed'), 'PACKAGE_UNKNOWN')
    nft_version = None
    nft = next((name for name in (NFT, '/usr/bin/nft') if pathlib.Path(name).exists()), None)
    if nft is not None:
        executable(nft)
        version_result = run([nft, '--version'], 8)
        need(version_result.returncode == 0 and len(version_result.stdout) <= 128,
             'NFT_UNAVAILABLE')
        nft_version = version_result.stdout.decode('ascii', errors='replace').strip()
        need(re.fullmatch(r'nftables v[0-9][ -~]{1,120}', nft_version) is not None,
             'NFT_UNAVAILABLE')
        package_state = 'installed'
    enabled = service_state('is-enabled')
    active = service_state('is-active')
    snapshot: Snapshot = {**identity, 'package': package_state,
                'nft_version': nft_version, 'service_enabled': enabled,
                'service_active': active}
    revision = hashlib.sha256(json.dumps(snapshot, sort_keys=True,
                                         separators=(',', ':')).encode('ascii')).hexdigest()
    return {'protocol': 1, 'state_revision': revision, **snapshot}

def install(expected: str) -> NftState:
    before = status()
    need(SHA.fullmatch(expected) is not None and
         before['state_revision'] == expected, 'STATE_CHANGED')
    if before['nft_version'] is not None:
        return before
    need(before['package'] in ('absent', 'not-installed') and
         before['service_enabled'] == 'not-found' and
         before['service_active'] in ('inactive', 'not-found', 'unknown'),
         'PACKAGE_STATE_UNSAFE')
    need(pathlib.Path(APT).is_file() and pathlib.Path(DPKG).is_file(), 'UNSUPPORTED_DEPENDENCIES')
    executable(APT)
    executable(DPKG)
    # The managed APT installation must leave nftables.service disabled. We never call
    # systemctl enable/start, nor execute nft with a ruleset.
    for argv, timeout in (([APT, '-o', 'DPkg::Lock::Timeout=30', 'update'], 240),
                          ([APT, '-o', 'DPkg::Lock::Timeout=30', 'install', '-y',
                            '--no-install-recommends', '--no-remove',
                            '--no-upgrade', 'nftables'], 300)):
        try:
            result = subprocess.run(argv, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                    timeout=timeout, check=False, env=ENV)
        except (OSError, subprocess.TimeoutExpired):
            raise Refused('APT_UNCERTAIN')
        need(result.returncode == 0, 'APT_FAILED')
    after = status()
    need(after['package'] == 'installed' and after['nft_version'] is not None,
         'POSTCHECK_FAILED')
    need(after['service_enabled'] == 'disabled' and
         after['service_active'] == 'inactive', 'SERVICE_CHANGED')
    return after

try:
    need(len(sys.argv) in (2, 3), 'ARGS')
    action = sys.argv[1]
    need(action in ('preview', 'install'), 'ARGS')
    if action == 'preview':
        need(len(sys.argv) == 2, 'ARGS')
        result = status()
    else:
        need(len(sys.argv) == 3, 'ARGS')
        result = install(sys.argv[2])
    print(json.dumps({'ok': True, **result}, sort_keys=True, separators=(',', ':')))
except (Refused, OSError, UnicodeError, ValueError, TypeError) as exc:
    code = str(exc) if isinstance(exc, Refused) else 'UNVERIFIED'
    print(json.dumps({'ok': False, 'error': code}, separators=(',', ':')))
    raise SystemExit(40)
'''
