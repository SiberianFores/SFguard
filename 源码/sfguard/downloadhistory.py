"""浏览器下载历史中的假 OpenSpeedy 下载线索（只读）.

只读读取 Chromium/Edge 的 History SQLite 数据库，不修改浏览器数据。
如果浏览器正在运行，先把数据库（以及 WAL/SHM）复制到临时目录再查询，
避免锁库；任何读取失败都只记录警告，不影响其余检查。
"""
from __future__ import annotations

import os
import shutil
import sqlite3
import tempfile
from datetime import datetime, timezone
from urllib.parse import urlparse

from . import ioc
from .util import Logger


def _chromium_history_files():
    """Yield (browser, profile, History path) for installed Chromium profiles."""
    local = os.environ.get("LOCALAPPDATA", "")
    roaming = os.environ.get("APPDATA", "")
    roots = []
    if local:
        roots.extend([
            ("Microsoft Edge", os.path.join(local, "Microsoft", "Edge", "User Data")),
            ("Google Chrome", os.path.join(local, "Google", "Chrome", "User Data")),
            ("Brave", os.path.join(local, "BraveSoftware", "Brave-Browser", "User Data")),
            ("Chromium", os.path.join(local, "Chromium", "User Data")),
            ("Vivaldi", os.path.join(local, "Vivaldi", "User Data")),
        ])
    if roaming:
        roots.extend([
            ("Opera", os.path.join(roaming, "Opera Software", "Opera Stable")),
            ("Opera GX", os.path.join(roaming, "Opera Software", "Opera GX Stable")),
        ])
    for browser, root in roots:
        if not root or not os.path.isdir(root):
            continue
        direct = os.path.join(root, "History")
        if os.path.isfile(direct):
            yield browser, os.path.basename(root), direct
        try:
            entries = os.scandir(root)
        except OSError:
            continue
        with entries:
            for entry in entries:
                if not entry.is_dir():
                    continue
                h = os.path.join(entry.path, "History")
                if os.path.isfile(h):
                    yield browser, entry.name, h


def _host_matches(url) -> bool:
    try:
        parsed = urlparse(str(url or ""))
        host = (parsed.hostname or "").lower().rstrip(".")
    except ValueError:
        return False
    if not host:
        return False
    return any(host == h or host.endswith("." + h)
               for h in ioc.ARMORSTEAL_DOWNLOAD_HOSTS) or (
        # delete.is is a generic file host; only flag a download there when the
        # path/name is clearly the OpenSpeedy bait, not an unrelated file.
        any(host == h or host.endswith("." + h)
            for h in ioc.ARMORSTEAL_DOWNLOAD_MIRROR_HOSTS)
        and "openspeedy" in (parsed.path or "").lower()
    )


def _chrome_time(value) -> str:
    """Chrome microsecond timestamp (since 1601 UTC) -> local display text."""
    try:
        dt = datetime.fromtimestamp(float(value) / 1_000_000 - 11644473600, tz=timezone.utc)
        return dt.astimezone().strftime("%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError, OSError, OverflowError):
        return str(value or "")


def _read_history_file(path: str) -> list[dict]:
    """Read one History SQLite DB from a temp copy and return matching download rows."""
    tmp = tempfile.mkdtemp(prefix="sfguard-history-")
    db = os.path.join(tmp, "History")
    try:
        shutil.copyfile(path, db)
        for suffix in ("-wal", "-shm", "-journal"):
            if os.path.isfile(path + suffix):
                shutil.copyfile(path + suffix, db + suffix)

        conn = sqlite3.connect(db, timeout=5)
        conn.row_factory = sqlite3.Row
        try:
            tables = {r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}
            if "downloads" not in tables:
                return []
            cols = {r[1] for r in conn.execute("PRAGMA table_info(downloads)")}
            wanted = [
                "id", "current_path", "target_path", "start_time",
                "referrer", "site_url", "tab_url", "tab_referrer_url", "mime_type",
            ]
            select = ", ".join(c if c in cols else f"NULL AS {c}" for c in wanted)
            rows = list(conn.execute(
                f"SELECT {select} FROM downloads ORDER BY start_time DESC LIMIT 5000"))

            chains: dict[int, list[str]] = {}
            if "downloads_url_chains" in tables:
                try:
                    for r in conn.execute(
                            "SELECT id, url FROM downloads_url_chains ORDER BY id, chain_index"):
                        chains.setdefault(int(r["id"]), []).append(str(r["url"] or ""))
                except sqlite3.DatabaseError:
                    pass

            out = []
            for row in rows:
                rid = int(row["id"])
                candidates = [
                    str(row["tab_url"] or ""), str(row["tab_referrer_url"] or ""),
                    str(row["referrer"] or ""), str(row["site_url"] or ""),
                ] + chains.get(rid, [])
                matched = []
                for u in candidates:
                    if _host_matches(u) and u not in matched:
                        matched.append(u)
                if not matched:
                    continue
                path_value = str(row["current_path"] or row["target_path"] or "")
                out.append({
                    "browser": "",
                    "profile": "",
                    "download_id": rid,
                    "path": path_value,
                    "name": os.path.basename(path_value) or "(未知文件名)",
                    "when": _chrome_time(row["start_time"]),
                    "urls": matched,
                    "mime_type": str(row["mime_type"] or ""),
                })
            return out
        finally:
            conn.close()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def scan_armorsteal_downloads(logger: Logger | None = None) -> list[dict]:
    """Return download-history hits pointing at the fake OpenSpeedy site/download host."""
    results: list[dict] = []
    for browser, profile, path in _chromium_history_files():
        try:
            rows = _read_history_file(path)
        except Exception as exc:
            if logger is not None:
                logger.warn(f"读取 {browser} 下载历史失败：{exc}")
            continue
        for row in rows:
            row["browser"] = browser
            row["profile"] = profile
            results.append(row)
    return results
