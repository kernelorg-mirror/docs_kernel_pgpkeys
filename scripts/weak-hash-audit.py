#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# Copyright Konstantin Ryabitsev <konstantin@linuxfoundation.org>
#
# Audit weak-hash usage in pgpkeys.git/keys/. Three independent reports,
# selectable via --uids, --subkeys and --cross-sigs (all run by default):
#
#   --uids        Keys whose UID self-bindings still use a weak hash.
#                 These UIDs are rejected by modern OpenPGP tooling
#                 regardless of any third-party certs on them, so any
#                 cross-cert pointing at them is moot until the
#                 keyholder rebinds from their own [C] secret key.
#                 Output: keyid, weak/total live-UID counts, primary uid.
#
#   --subkeys     Keys with a live subkey that modern tooling rejects:
#                 its binding uses a weak hash, or, for a signing
#                 subkey, the back-signature embedded in the binding
#                 does. A key can have every UID rebound and still fail
#                 here. Judged by rebind-modern-hash.py's own rules, so
#                 a subkey replaced by a newer signing subkey drops out.
#                 Output: keyid, weak-binding and weak-back-signature
#                 counts, primary uid.
#
#   --cross-sigs  Per-certifier count of keys where the certifier's
#                 latest exportable cert on a live UID is still a weak
#                 hash. Sorted by count descending. UIDs with weak
#                 self-bindings ARE counted here -- those sigs are real
#                 packets in the repo, and re-signing them pays off as
#                 soon as the keyholder rebinds.
#                 Output: keyid, count, developer name.
#
# "Weak" means SHA-1, MD5, or RIPEMD-160 -- the same set
# resign-modern-hash.py rejects. In practice MD5 and RIPEMD-160 are
# vanishingly rare in this keyring, so the numbers are SHA-1-driven.
#
# Counting semantics for --cross-sigs: only the LATEST exportable sig
# per (issuer, target UID) is examined, so any certifier who has
# already re-signed that UID with a modern hash drops out automatically.
# Revoked / expired / invalid UIDs are skipped (the keyholder has told
# the world to ignore them).

from __future__ import annotations

import argparse
import importlib.util
import os
import shutil
import subprocess
import sys
from typing import Protocol, TypedDict, cast

HERE = os.path.dirname(os.path.abspath(__file__))


# Mirrors of the TypedDicts defined in resign-modern-hash.py. Kept here
# (rather than imported) because the source module's filename contains
# a dash, which blocks `import` -- including mypy's static import.
class _Sig(TypedDict):
    issuer_keyid: str
    created: int
    sig_class: str
    hash_id: int


class _Uid(TypedDict):
    label: str
    validity: str
    is_attr: bool
    sigs: list[_Sig]


class _Entry(TypedDict):
    primary_fpr: str
    primary_keyid: str
    primary_uid: str
    primary_validity: str
    primary_bits: int
    primary_algo: int
    uids: list[_Uid]


# Mirrors of the TypedDicts defined in rebind-modern-hash.py, for the
# same reason.
class _RbSig(TypedDict):
    issuer_keyid: str
    created: int
    sig_class: str
    hash_id: int
    backsig_hash_id: int


class _RbItem(TypedDict):
    kind: str
    validity: str
    label: str
    fingerprint: str
    gpg_index: int
    created_unix: int
    expire_unix: int
    capabilities: str
    sigs: list[_RbSig]


class _RbAssessed(TypedDict):
    item: _RbItem
    status: str
    latest: _RbSig | None
    skip: str | None


class _RebindModule(Protocol):
    """Subset of rebind-modern-hash.py's surface that this script uses."""

    def _parse_list_sigs(self, output: str) -> tuple[str, str | None, list[_RbItem]]: ...
    def _parse_backsigs(self, output: str) -> dict[tuple[str, int], int]: ...
    def _attach_backsigs(
        self, items: list[_RbItem], backsigs: dict[tuple[str, int], int]
    ) -> None: ...
    def _assess(self, items: list[_RbItem], primary_keyid: str | None) -> list[_RbAssessed]: ...


# One key of the --subkeys view: (primary keyid, assessed items)
_KeyView = tuple[str, list[_RbAssessed]]


class _RmhModule(Protocol):
    """Subset of resign-modern-hash.py's surface that this script uses."""

    WEAK_HASH_IDS: set[int]
    SKIP_VALIDITIES: dict[str, str]
    EXPORTABLE_CERT_CLASSES: set[str]
    LOCAL_CERT_CLASSES: set[str]
    ALL_CERT_CLASSES: set[str]
    CERT_REVOC_CLASSES: set[str]

    def _gpg_bin(self) -> str: ...
    def _repo_keys_dir(self) -> str: ...
    def _build_repo_keyring(self, gpg: str, keys_dir: str) -> str: ...
    def _run_gpg(
        self,
        gpg: str,
        args: list[str],
        check: bool = ...,
        stdin_bytes: bytes | None = ...,
    ) -> subprocess.CompletedProcess[bytes]: ...
    def _parse_keyring_sigs(self, output: str) -> list[_Entry]: ...


def _load_sibling(filename: str) -> object:
    """Import a sibling script, e.g. resign-modern-hash.py.

    Same pattern as scripts/rebind-modern-hash.py. The siblings have a
    dash in their filename so a plain `import` won't work; we load them
    via importlib instead. Module-level code in the siblings is just
    imports + definitions (main() is gated behind
    `if __name__ == "__main__"`), so this is side-effect free.
    """
    spec = importlib.util.spec_from_file_location(
        filename.removesuffix('.py').replace('-', '_'),
        os.path.join(HERE, filename),
    )
    if spec is None or spec.loader is None:
        sys.exit(f'error: failed to locate {filename}')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _load_helpers() -> _RmhModule:
    return cast('_RmhModule', _load_sibling('resign-modern-hash.py'))


def _load_rebind() -> _RebindModule:
    return cast('_RebindModule', _load_sibling('rebind-modern-hash.py'))


def _subkey_view(
    rmh: _RmhModule, gpg: str, home: str, list_sigs: str, rebind: _RebindModule
) -> list[_KeyView]:
    """Assess every key's subkeys the way rebind-modern-hash.py does.

    rebind's parser reads one key at a time, so the keyring listing is
    split at each primary key. Back-signatures only show in the packet
    dump, which is read once for the whole keyring.
    """
    exported = rmh._run_gpg(gpg, ['--homedir', home, '--export']).stdout
    packets = rmh._run_gpg(gpg, ['--homedir', home, '--list-packets'], stdin_bytes=exported).stdout
    backsigs = rebind._parse_backsigs(packets.decode('utf-8', errors='replace'))

    chunks: list[list[str]] = []
    for line in list_sigs.splitlines():
        if line.startswith('pub:'):
            chunks.append([])
        if chunks:
            chunks[-1].append(line)
    view: list[_KeyView] = []
    for chunk in chunks:
        _, primary_keyid, items = rebind._parse_list_sigs('\n'.join(chunk))
        rebind._attach_backsigs(items, backsigs)
        view.append(((primary_keyid or '').upper(), rebind._assess(items, primary_keyid)))
    return view


def _build_repo_view(
    rmh: _RmhModule, rebind: _RebindModule | None
) -> tuple[list[_Entry], list[_KeyView]]:
    """Parse the repo keyring; the subkey view only if rebind is given."""
    gpg = rmh._gpg_bin()
    keys_dir = rmh._repo_keys_dir()
    print('Building analysis keyring...', end='', flush=True)
    home = rmh._build_repo_keyring(gpg, keys_dir)
    try:
        res = rmh._run_gpg(gpg, ['--homedir', home, '--with-colons', '--list-sigs'])
        list_sigs = res.stdout.decode('utf-8', errors='replace')
        entries = rmh._parse_keyring_sigs(list_sigs)
        subkeys = _subkey_view(rmh, gpg, home, list_sigs, rebind) if rebind else []
    finally:
        shutil.rmtree(home, ignore_errors=True)
    print(f' {len(entries)} keys.')
    return entries, subkeys


def _report_uids(entries: list[_Entry], rmh: _RmhModule) -> None:
    """List keys where at least one live UID has a weak self-binding."""
    rows: list[tuple[_Entry, int, int]] = []
    for e in entries:
        pkid = e['primary_keyid'].upper()
        weak = 0
        total = 0
        for u in e['uids']:
            if u['is_attr']:
                continue
            if u['validity'] in rmh.SKIP_VALIDITIES:
                continue
            self_sigs = [
                s
                for s in u['sigs']
                if s['issuer_keyid'].upper() == pkid
                and s['sig_class'] in (rmh.EXPORTABLE_CERT_CLASSES | rmh.LOCAL_CERT_CLASSES)
            ]
            if not self_sigs:
                continue  # malformed UID; skip from both numerator and denom
            total += 1
            latest = max(self_sigs, key=lambda s: s['created'])
            if latest['hash_id'] in rmh.WEAK_HASH_IDS:
                weak += 1
        if weak:
            rows.append((e, weak, total))

    print()
    print('=== Keys with weak-hash UID self-bindings ===')
    print()
    if not rows:
        print('(none)')
        return

    # Sort by weak count desc, then keyid for stability.
    rows.sort(key=lambda r: (-r[1], r[0]['primary_keyid']))
    print(f'{"keyid":<16}  {"weak":>4}  {"total":>5}  primary uid')
    print(f'{"-" * 16}  {"-" * 4}  {"-" * 5}  {"-" * 11}')
    for e, weak, total in rows:
        kid = e['primary_keyid'].upper()
        print(f'{kid:<16}  {weak:>4}  {total:>5}  {e["primary_uid"]}')
    s = '' if len(rows) == 1 else 's'
    print()
    print(f'{len(rows)} key{s} with at least one weak-bound live UID.')


def _report_subkeys(entries: list[_Entry], view: list[_KeyView]) -> None:
    """List keys with a live subkey that has a weak binding or back-sig."""
    name_by_keyid = {e['primary_keyid'].upper(): e['primary_uid'] for e in entries}
    rows: list[tuple[str, int, int]] = []
    for keyid, assessed in view:
        live = [a for a in assessed if a['item']['kind'] == 'subkey' and not a['skip']]
        bind = sum(1 for a in live if a['status'] == 'weak')
        back = sum(1 for a in live if a['status'] == 'weak-backsig')
        if bind or back:
            rows.append((keyid, bind, back))

    print()
    print('=== Keys with weak-hash subkey bindings ===')
    print()
    if not rows:
        print('(none)')
        return

    rows.sort(key=lambda r: (-(r[1] + r[2]), r[0]))
    print(f'{"keyid":<16}  {"bind":>4}  {"back":>4}  primary uid')
    print(f'{"-" * 16}  {"-" * 4}  {"-" * 4}  {"-" * 11}')
    for keyid, bind, back in rows:
        print(f'{keyid:<16}  {bind:>4}  {back:>4}  {name_by_keyid.get(keyid, "?")}')
    s = '' if len(rows) == 1 else 's'
    print()
    print(f'{len(rows)} key{s} with at least one weakly-bound live subkey.')
    print('bind: subkeys whose binding uses a weak hash; the keyholder rebinds them.')
    print('back: signing subkeys whose back-signature does; these need a new')
    print('      signing subkey. scripts/rebind-modern-hash.py prints both fixes.')


def _report_cross_sigs(entries: list[_Entry], rmh: _RmhModule) -> None:
    """Per-certifier count of keys with a live weak-hash cross-cert."""
    name_by_keyid: dict[str, str] = {
        e['primary_keyid'].upper(): (e['primary_uid'] or '?') for e in entries if e['primary_keyid']
    }

    weak_targets: dict[str, set[str]] = {}
    for entry in entries:
        primary_keyid = entry['primary_keyid'].upper()
        primary_fpr = entry['primary_fpr'].upper()
        for uid in entry['uids']:
            if uid['is_attr']:
                continue
            if uid['validity'] in rmh.SKIP_VALIDITIES:
                continue
            by_issuer: dict[str, list[_Sig]] = {}
            for sig in uid['sigs']:
                iid = sig['issuer_keyid'].upper()
                if iid == primary_keyid:
                    continue
                if sig['sig_class'] not in rmh.ALL_CERT_CLASSES:
                    continue
                by_issuer.setdefault(iid, []).append(sig)
            for iid, sigs in by_issuer.items():
                latest = max(sigs, key=lambda s: s['created'])
                if latest['sig_class'] in rmh.CERT_REVOC_CLASSES:
                    continue  # issuer revoked their cert
                if latest['sig_class'] not in rmh.EXPORTABLE_CERT_CLASSES:
                    continue  # local sig, not in repo bundle
                if latest['hash_id'] not in rmh.WEAK_HASH_IDS:
                    continue
                weak_targets.setdefault(iid, set()).add(primary_fpr)

    print()
    print('=== Certifiers with live weak-hash cross-signatures ===')
    print()
    if not weak_targets:
        print('(none)')
        return

    rows = sorted(
        weak_targets.items(),
        key=lambda kv: (-len(kv[1]), kv[0]),
    )
    print(f'{"keyid":<16}  {"count":>5}  developer')
    print(f'{"-" * 16}  {"-" * 5}  {"-" * 9}')
    for iid, fprs in rows:
        name = name_by_keyid.get(iid, '(unknown)')
        print(f'{iid:<16}  {len(fprs):>5}  {name}')
    s = '' if len(rows) == 1 else 's'
    print()
    print(f'{len(rows)} certifier{s} with weak-hash cross-certs.')


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            'Audit weak-hash usage in pgpkeys.git/keys/. With no flags '
            'all reports run; pass --uids, --subkeys or --cross-sigs to '
            'scope to just those sections.'
        ),
    )
    parser.add_argument(
        '--uids',
        action='store_true',
        help=(
            'Report keys whose UID self-bindings still use a weak hash '
            '(SHA-1/MD5/RIPEMD-160). Modern OpenPGP tooling rejects '
            'such UIDs regardless of any third-party certs on them; the '
            'keyholder must rebind from their own [C] secret key to fix.'
        ),
    )
    parser.add_argument(
        '--subkeys',
        action='store_true',
        help=(
            'Report keys with a live subkey whose binding, or whose '
            'back-signature (signing subkeys), uses a weak hash. '
            'Modern OpenPGP tooling rejects such subkeys even when '
            'every UID is rebound.'
        ),
    )
    parser.add_argument(
        '--cross-sigs',
        action='store_true',
        help=(
            "Report per-certifier count of keys where the certifier's "
            'latest exportable cert on a live UID is still a weak hash. '
            'Sorted by count descending.'
        ),
    )
    args = parser.parse_args()

    show_uids: bool = args.uids
    show_subkeys: bool = args.subkeys
    show_cross: bool = args.cross_sigs
    if not (show_uids or show_subkeys or show_cross):
        show_uids = show_subkeys = show_cross = True

    rmh = _load_helpers()
    entries, subkeys = _build_repo_view(rmh, _load_rebind() if show_subkeys else None)

    if show_uids:
        _report_uids(entries, rmh)
    if show_subkeys:
        _report_subkeys(entries, subkeys)
    if show_cross:
        _report_cross_sigs(entries, rmh)
    return 0


if __name__ == '__main__':
    sys.exit(main())
