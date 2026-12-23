# -*- coding: utf-8 -*-
"""「排除此项」清单：用户手动放行的 finding 不再参与一键修复 / --fix。

存放位置：<data_root>/data/exclusions.json
数据格式：{"version": 1, "excluded": {"<finding-id>": {"title": "...", "added": "..."}}}
"""

from __future__ import annotations

import json
import os
import threading

from .util import data_root, now_iso

_lock = threading.RLock()


def path() -> str:
    return os.path.join(data_root(), "data", "exclusions.json")


def _read_all() -> dict:
    try:
        with open(path(), "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    if isinstance(data, dict):
        ex = data.get("excluded")
        if isinstance(ex, dict):
            return ex
        ids = data.get("ids")
        if isinstance(ids, list):
            return {str(i): {} for i in ids}
    if isinstance(data, list):
        return {str(i): {} for i in data}
    return {}


def _save(entries: dict) -> None:
    p = path()
    os.makedirs(os.path.dirname(p), exist_ok=True)
    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"version": 1, "excluded": entries}, f, ensure_ascii=False, indent=2)
    os.replace(tmp, p)


def load_ids() -> set[str]:
    """返回所有已排除的 finding id。"""
    with _lock:
        return set(_read_all().keys())


def load_entries() -> dict:
    with _lock:
        return dict(_read_all())


def add(finding_id: str, title: str = "") -> None:
    with _lock:
        entries = _read_all()
        entries[finding_id] = {"title": title, "added": now_iso()}
        _save(entries)


def remove(finding_id: str) -> bool:
    with _lock:
        entries = _read_all()
        if finding_id not in entries:
            return False
        del entries[finding_id]
        _save(entries)
        return True


def clear() -> None:
    with _lock:
        _save({})
