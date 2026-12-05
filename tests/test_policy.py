"""Atomic private persistence for `Policy.save()`."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest

from eugene_plexus_site_host.policy import Policy


def test_policy_save_ignores_preexisting_tmp_file_and_uses_o_excl_0600(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`Policy.save()` writes through a randomized O_EXCL 0o600 temp file so a
    predictable `policy.tmp` sitting beside `policy.json` is never touched."""
    policy_path = tmp_path / "policy.json"
    decoy_tmp = policy_path.with_suffix(".tmp")
    decoy_tmp.write_text("do-not-touch", encoding="utf-8")

    opens: list[tuple[Path, int, int]] = []
    real_open = os.open

    def tracking_open(path: Any, flags: int, mode: int = 0o777, *args: Any, **kwargs: Any) -> int:
        opens.append((Path(os.fsdecode(path)), flags, mode))
        return real_open(path, flags, mode, *args, **kwargs)

    monkeypatch.setattr(os, "open", tracking_open)

    policy = Policy(policy_path, owner="person-ada")
    policy.set_owner_in_dev_mode(True)

    assert decoy_tmp.exists()
    assert decoy_tmp.read_text(encoding="utf-8") == "do-not-touch"
    saved = json.loads(policy_path.read_text(encoding="utf-8"))
    assert saved["ownerInDevMode"] is True
    assert opens, "expected os.open to be used for atomic private write"
    opened_path, flags, mode = opens[0]
    assert opened_path != decoy_tmp
    assert flags & os.O_EXCL
    assert not (flags & os.O_TRUNC)
    assert mode == 0o600


def test_policy_save_ignores_preexisting_tmp_symlink(tmp_path: Path) -> None:
    """A pre-existing `policy.tmp` symlink beside `policy.json` is neither
    followed nor overwritten by `Policy.save()`."""
    policy_path = tmp_path / "policy.json"
    sentinel = tmp_path / "outside-target.txt"
    sentinel.write_text("sentinel-intact", encoding="utf-8")
    decoy_tmp = policy_path.with_suffix(".tmp")
    try:
        os.symlink(sentinel, decoy_tmp)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"symlinks unavailable in this environment: {exc}")

    policy = Policy(policy_path, owner="person-ada")
    policy.set_owner_in_dev_mode(True)

    assert decoy_tmp.is_symlink()
    assert sentinel.read_text(encoding="utf-8") == "sentinel-intact"
    saved = json.loads(policy_path.read_text(encoding="utf-8"))
    assert saved["ownerInDevMode"] is True
