# SPDX-License-Identifier: GPL-2.0-only
# Copyright Konstantin Ryabitsev <konstantin@linuxfoundation.org>
#
# Tests for scripts/rebind-modern-hash.py.
#
# A signing subkey carries a back-signature (class 0x19) made by the
# subkey itself and embedded in its binding signature. Sequoia rejects
# the subkey when that back-signature uses SHA-1, even if the binding
# around it is SHA-512, and gpg keeps the old back-signature when it
# re-signs a binding. These tests make sure the script finds such
# subkeys and prints a repair that works: a new back-signature made by
# Sequoia's sq, which keeps the subkey, or a new signing subkey when sq
# can't reach the secret key. They use Junio Hamano's real key (SHA-512 bindings around SHA-1
# back-signatures) and keys generated to match.
#
# The report skips expired subkeys, so only the packet parser is tested
# on Junio's key, whose signing subkeys expire in 2028. The report tests
# use generated keys that never expire, or that expire a fixed time from
# today.
#
# Run with: uv run --no-project --with pytest pytest scripts/tests
from __future__ import annotations

import datetime
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Protocol, cast

import pytest

HERE = Path(__file__).resolve().parent
SCRIPT = HERE.parent / 'rebind-modern-hash.py'
JUNIO = HERE / 'fixtures' / '20D04E5A713660A7.asc'
# Junio's two signing subkeys; his encryption subkey has no back-signature
JUNIO_SIGN = ('B0B5E88696AFE6CB', '7594EEC7B3F7CAC9')
# Generated, never expires: a signing subkey with a SHA-512 binding
# around a SHA-1 back-signature, and an encryption subkey with a SHA-1
# binding
MIXED = HERE / 'fixtures' / 'A6FEA5AEA9190712.asc'
MIXED_SIGN = '373134A8EEB8F046'
MIXED_ENC = '7C258EA6E3C834E5'

SHA1 = 2
WEAK = {1, 2, 3}  # MD5, SHA-1, RIPEMD-160

# Make gpg create SHA-1 signatures, as it did when the old keys were made
WEAK_OPTS = (
    '--allow-weak-key-signatures',
    '--allow-weak-digest-algos',
    '--cert-digest-algo',
    'SHA1',
    '--digest-algo',
    'SHA1',
)


def expiry_in(years: int) -> str:
    """A subkey expiration date that stays in the future."""
    day = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=365 * years)
    return day.strftime('%Y-%m-%d')


needs_gpg = pytest.mark.skipif(shutil.which('gpg') is None, reason='gpg is not installed')
needs_sq = pytest.mark.skipif(shutil.which('sq') is None, reason='sq is not installed')


class _Rebind(Protocol):
    def _parse_backsigs(self, output: str) -> dict[tuple[str, int], int]: ...


def _load_script() -> _Rebind:
    # Dash in the filename blocks a plain import.
    spec = importlib.util.spec_from_file_location('rebind_modern_hash', SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return cast(_Rebind, mod)


rmh = _load_script()


def gpg(home: Path, *args: str, stdin: bytes | None = None) -> bytes:
    # No passphrase on the test keys, so loopback never has to ask
    res = subprocess.run(
        [
            'gpg',
            '--homedir',
            str(home),
            '--batch',
            '--quiet',
            '--pinentry-mode',
            'loopback',
            '--passphrase',
            '',
            *args,
        ],
        input=stdin,
        capture_output=True,
        check=True,
    )
    return res.stdout


def backsigs_of(home: Path, fpr: str) -> dict[str, int]:
    """Back-signature hash of each subkey's newest binding, by keyid."""
    packets = gpg(home, '--list-packets', stdin=gpg(home, '--export', fpr)).decode()
    newest: dict[str, tuple[int, int]] = {}
    for (keyid, created), hash_id in rmh._parse_backsigs(packets).items():
        if keyid not in newest or created > newest[keyid][0]:
            newest[keyid] = (created, hash_id)
    return {keyid: hash_id for keyid, (_, hash_id) in newest.items()}


def run_script(*args: str, home: Path | None = None) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    if home is not None:
        env['GNUPGHOME'] = str(home)
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
    )


def recipe_commands(stdout: str) -> list[str]:
    """The shell commands of a printed recipe, one string each."""
    joined = stdout.replace('\\\n', ' ')
    starts = ('gpg ', 'sq ', 'tmp=', 'rm ')
    return [' '.join(line.split()) for line in joined.splitlines() if line.startswith(starts)]


def run_recipe(cmds: list[str], home: Path, sq_home: Path) -> None:
    """Run a recipe as the keyholder would: pasted into one shell."""
    batch = 'gpg --batch --pinentry-mode loopback --passphrase "" '
    script = '\n'.join(batch + c[4:] if c.startswith('gpg ') else c for c in cmds)
    subprocess.run(
        ['sh', '-ec', script],
        # Keep sq away from the real cert store of whoever runs the tests
        env={**os.environ, 'GNUPGHOME': str(home), 'SEQUOIA_HOME': str(sq_home)},
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=True,
    )


@needs_gpg
def test_parse_backsigs_finds_weak_backsigs(tmp_path: Path) -> None:
    # The binding gpg uses for each subkey is its newest one; Junio's
    # signing subkeys have SHA-1 back-signatures in theirs, and the
    # encryption subkey has none, as it never signs.
    packets = subprocess.run(
        ['gpg', '--homedir', str(tmp_path), '--list-packets', str(JUNIO)],
        capture_output=True,
        check=True,
    ).stdout.decode()

    found = rmh._parse_backsigs(packets)

    assert {keyid for keyid, _ in found} == set(JUNIO_SIGN)
    assert set(found.values()) == {SHA1}


def test_parse_backsigs_forgets_subkey_at_next_key() -> None:
    # The audit dumps the whole keyring at once. A binding must never be
    # credited to a subkey of the key before it, or one key's problem
    # shows up on another.
    packets = """\
:public key packet:
\tkeyid: 1111111111111111
:public sub key packet:
\tkeyid: 2222222222222222
:signature packet: algo 1, keyid 1111111111111111
\tversion 4, created 100, md5len 0, sigclass 0x18
\tsubpkt 32 len 307 (signature: v4, class 0x19, algo 1, digest algo 10)
:public key packet:
\tkeyid: 3333333333333333
:signature packet: algo 1, keyid 3333333333333333
\tversion 4, created 200, md5len 0, sigclass 0x18
\tsubpkt 32 len 307 (signature: v4, class 0x19, algo 1, digest algo 2)
"""

    assert rmh._parse_backsigs(packets) == {('2222222222222222', 100): 10}


@needs_gpg
def test_report_on_weak_backsig() -> None:
    # The SHA-512 binding must not hide the SHA-1 back-signature, and
    # that subkey gets the sq repair, not a gpg rebind that would keep
    # the same back-signature. A new signing subkey is only the fallback,
    # so it must not be among the commands to run.
    res = run_script(str(MIXED))

    assert res.returncode == 1
    assert re.search(r'\[WEAK\] Sub #\d +SHA512 \(back-sig SHA1\) +0x%s' % MIXED_SIGN, res.stdout)
    cmds = recipe_commands(res.stdout)
    assert len([c for c in cmds if c.startswith('sq cert lint --fix ')]) == 1
    assert not [c for c in cmds if '--quick-add-key' in c]
    # The fallback has no expiration, like the subkey it replaces
    assert re.search(r'^# +gpg --quick-add-key [0-9A-F]{40} ed25519 sign 0$', res.stdout, re.M)
    expire = [c for c in cmds if '--quick-set-expire' in c]
    assert len(expire) == 1
    assert MIXED_ENC in expire[0]
    assert 'addcardkey' in res.stdout


@pytest.fixture(scope='module')
def weak_backsig_template(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """A key in Junio's state: SHA-512 bindings, SHA-1 back-signature.

    Made like such keys were: everything with SHA-1 first, then the UID
    and the subkey binding re-signed with SHA-512. RSA, as gpg won't
    make a SHA-1 signature with an ed25519 key.
    """
    home = tmp_path_factory.mktemp('template') / 'gnupg'
    home.mkdir(mode=0o700)
    gpg(home, *WEAK_OPTS, '--quick-gen-key', 'Test <test@example.org>', 'rsa2048', 'cert', 'never')
    fpr = primary_fpr(home)
    gpg(home, *WEAK_OPTS, '--quick-add-key', fpr, 'rsa2048', 'sign', expiry_in(3))
    gpg(
        home,
        '--cert-digest-algo',
        'SHA512',
        '--quick-set-primary-uid',
        fpr,
        'Test <test@example.org>',
    )
    gpg(
        home,
        '--cert-digest-algo',
        'SHA512',
        '--quick-set-expire',
        fpr,
        expiry_in(3),
        subkey_fprs(home)[0],
    )
    gpg_kill(home)
    return home


@pytest.fixture
def weak_backsig_home(weak_backsig_template: Path, tmp_path: Path) -> Path:
    home = tmp_path / 'gnupg'
    shutil.copytree(weak_backsig_template, home)
    return home


def primary_fpr(home: Path) -> str:
    out = gpg(home, '--with-colons', '--list-keys').decode()
    return next(line.split(':')[9] for line in out.splitlines() if line.startswith('fpr:'))


def subkey_fprs(home: Path) -> list[str]:
    out = gpg(home, '--with-colons', '--list-keys').decode()
    return [line.split(':')[9] for line in out.splitlines() if line.startswith('fpr:')][1:]


def subkey_expires(home: Path, fpr: str) -> list[str]:
    out = gpg(home, '--with-colons', '--list-keys', fpr).decode()
    return [line.split(':')[6] for line in out.splitlines() if line.startswith('sub:')]


def gpg_kill(home: Path) -> None:
    subprocess.run(['gpgconf', '--homedir', str(home), '--kill', 'all'], check=False)


@needs_gpg
def test_rebind_keeps_weak_backsig(weak_backsig_home: Path) -> None:
    # Why the recipe needs sq: re-signing the binding with gpg gives it
    # a modern hash but carries the old back-signature over unchanged.
    # If a gpg release ever makes a new one, the recipe can go back to
    # --quick-set-expire for these subkeys.
    fpr = primary_fpr(weak_backsig_home)
    sub = subkey_fprs(weak_backsig_home)[0]
    try:
        gpg(
            weak_backsig_home,
            '--cert-digest-algo',
            'SHA512',
            '--quick-set-expire',
            fpr,
            expiry_in(4),
            sub,
        )
        assert backsigs_of(weak_backsig_home, fpr) == {sub[-16:]: SHA1}
    finally:
        gpg_kill(weak_backsig_home)


@needs_gpg
@needs_sq
def test_recipe_fixes_weak_backsig(weak_backsig_home: Path, tmp_path: Path) -> None:
    # Running the printed recipe must leave a key that --verify passes,
    # and it must be the same subkey: people who verify the keyholder's
    # signatures have copies of the key that know no other.
    fpr = primary_fpr(weak_backsig_home)
    sub = subkey_fprs(weak_backsig_home)[0]
    try:
        expires = subkey_expires(weak_backsig_home, fpr)
        before = run_script('--fpr', fpr, home=weak_backsig_home)
        assert before.returncode == 1
        run_recipe(recipe_commands(before.stdout), weak_backsig_home, tmp_path / 'sq')

        after = run_script('--verify', '--fpr', fpr, home=weak_backsig_home)
        assert after.returncode == 0, after.stdout
        assert re.search(r'\[ OK \] Sub #1 .*0x%s$' % sub[-16:], after.stdout, re.M)
        assert subkey_fprs(weak_backsig_home) == [sub]
        assert backsigs_of(weak_backsig_home, fpr)[sub[-16:]] not in WEAK
        assert subkey_expires(weak_backsig_home, fpr) == expires
    finally:
        gpg_kill(weak_backsig_home)


@needs_gpg
def test_newer_strong_subkey_supersedes(weak_backsig_home: Path) -> None:
    # The fallback for a subkey sq can't repair: once a newer, sound
    # signing subkey exists, the weak one no longer counts against the
    # key.
    fpr = primary_fpr(weak_backsig_home)
    weak = subkey_fprs(weak_backsig_home)[0]
    try:
        # Creation times have a resolution of one second
        time.sleep(1.1)
        gpg(weak_backsig_home, '--quick-add-key', fpr, 'ed25519', 'sign', expiry_in(3))
        new = subkey_fprs(weak_backsig_home)[1]
        res = run_script('--verify', '--fpr', fpr, home=weak_backsig_home)
        assert res.returncode == 0, res.stdout
        assert re.search(
            r'\[SKIP\] Sub #1 .*0x%s \(superseded by 0x%s\)' % (weak[-16:], new[-16:]), res.stdout
        )
    finally:
        gpg_kill(weak_backsig_home)


@needs_gpg
def test_older_strong_subkey_does_not_supersede(weak_backsig_home: Path) -> None:
    # Only a newer signing subkey replaces a weak one: gpg signs with the
    # newest, so an older good subkey would never be used.
    fpr = primary_fpr(weak_backsig_home)
    try:
        gpg(weak_backsig_home, '--quick-add-key', fpr, 'ed25519', 'sign', expiry_in(3))
        weak = subkey_fprs(weak_backsig_home)[0]
        # A weak subkey made after the good one is what gpg signs with
        gpg(
            weak_backsig_home,
            *WEAK_OPTS,
            '--quick-add-key',
            fpr,
            'rsa2048',
            'sign',
            expiry_in(3),
        )
        newest = subkey_fprs(weak_backsig_home)[2]
        res = run_script('--verify', '--fpr', fpr, home=weak_backsig_home)
        assert res.returncode == 1
        assert re.search(r'\[SKIP\] .*0x%s \(superseded' % weak[-16:], res.stdout)
        assert re.search(r'\[WEAK\] .*0x%s' % newest[-16:], res.stdout)
    finally:
        gpg_kill(weak_backsig_home)
