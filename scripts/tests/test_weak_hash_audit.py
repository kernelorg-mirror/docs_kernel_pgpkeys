# SPDX-License-Identifier: GPL-2.0-only
# Copyright Konstantin Ryabitsev <konstantin@linuxfoundation.org>
#
# Tests for the --subkeys report of scripts/weak-hash-audit.py.
#
# Sequoia rejects a subkey whose binding, or whose back-signature, uses
# a weak hash. A key can have every UID rebound with SHA-512 and still
# fail that way, so the UID report alone lets such keys through. These
# tests run the audit over a small keys/ tree:
#
#   A6FEA5AEA9190712  generated: a weak encryption subkey binding, and
#                     a signing subkey with a SHA-1 back-signature
#   653928BBBB2638F1  David Cohen: a weak encryption subkey binding
#   958A4C04730462CC  Moritz Fischer: weak subkeys, but both revoked
#   63291AE98A867C23  Benno Lossin: everything SHA-512
#   FFD75A70E057E47A  generated: SHA-512 UID and binding, SHA-1
#                     back-signature -- invisible to the UID report
#
# The report leaves out expired subkeys, so every key that must show up
# in it never expires.
#
# Run with: uv run --no-project --with pytest pytest scripts/tests
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
SCRIPTS = HERE.parent
FIXTURES = HERE / 'fixtures'
KEYIDS = (
    'A6FEA5AEA9190712',
    '653928BBBB2638F1',
    '958A4C04730462CC',
    '63291AE98A867C23',
    'FFD75A70E057E47A',
)
BACKSIG_ONLY = 'FFD75A70E057E47A'

needs_gpg = pytest.mark.skipif(shutil.which('gpg') is None, reason='gpg is not installed')


@pytest.fixture
def audit(tmp_path: Path) -> Path:
    """The audit and its sibling scripts beside a keys/ of the fixtures.

    The scripts find keys/ relative to their own location, so they are
    copied rather than pointed at the tree.
    """
    scripts = tmp_path / 'scripts'
    scripts.mkdir()
    for name in ('weak-hash-audit.py', 'resign-modern-hash.py', 'rebind-modern-hash.py'):
        shutil.copy(SCRIPTS / name, scripts / name)
    keys = tmp_path / 'keys'
    keys.mkdir()
    for keyid in KEYIDS:
        shutil.copy(FIXTURES / f'{keyid}.asc', keys / f'{keyid}.asc')
    return scripts / 'weak-hash-audit.py'


def run_audit(audit: Path, *args: str) -> str:
    res = subprocess.run(
        [sys.executable, str(audit), *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return res.stdout


def table(stdout: str, title: str) -> dict[str, list[str]]:
    """Rows of one report section, by keyid."""
    section = stdout.split(f'=== {title} ===', 1)[1].split('\n===', 1)[0]
    rows: dict[str, list[str]] = {}
    for line in section.splitlines():
        fields = line.split()
        if fields and len(fields[0]) == 16 and fields[0].isalnum() and fields[0] != 'keyid':
            rows[fields[0]] = fields[1:]
    return rows


@needs_gpg
def test_subkeys_report(audit: Path) -> None:
    # Weak bindings and weak back-signatures are counted apart, because
    # they take different fixes; revoked subkeys and clean keys are left
    # out.
    rows = table(run_audit(audit, '--subkeys'), 'Keys with weak-hash subkey bindings')

    assert {keyid: r[:2] for keyid, r in rows.items()} == {
        'A6FEA5AEA9190712': ['1', '1'],
        '653928BBBB2638F1': ['1', '0'],
        BACKSIG_ONLY: ['0', '1'],
    }


@needs_gpg
def test_default_run_includes_subkeys(audit: Path) -> None:
    # The key with only a weak back-signature is the one the UID report
    # can't see, so a plain run must show it in the subkey report.
    out = run_audit(audit)

    assert BACKSIG_ONLY not in table(out, 'Keys with weak-hash UID self-bindings')
    assert BACKSIG_ONLY in table(out, 'Keys with weak-hash subkey bindings')
    assert '=== Certifiers with live weak-hash cross-signatures ===' in out


@needs_gpg
def test_uids_only_skips_subkeys(audit: Path) -> None:
    out = run_audit(audit, '--uids')

    assert 'subkey bindings' not in out
