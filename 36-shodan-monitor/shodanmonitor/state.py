"""
state.py
--------
Local JSON-file persistence of the last known Shodan snapshot per
target, so `diff.py` can compare "what Shodan shows now" against "what
it showed last time we checked" and report only what changed.
"""

from __future__ import annotations

import json
import os
from typing import Optional

from .client import HostSnapshot


def load_state(path: str) -> dict[str, HostSnapshot]:
    if not os.path.exists(path):
        return {}
    with open(path, "r", encoding="utf-8") as f:
        raw = json.load(f)
    return {target: HostSnapshot.from_dict(data) for target, data in raw.items()}


def save_state(path: str, state: dict[str, HostSnapshot]) -> None:
    raw = {target: snap.to_dict() for target, snap in state.items()}
    tmp_path = f"{path}.tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(raw, f, indent=2, sort_keys=True)
    os.replace(tmp_path, path)  # atomic on POSIX, avoids a half-written state file


def get_previous(state: dict[str, HostSnapshot], target: str) -> Optional[HostSnapshot]:
    return state.get(target)
