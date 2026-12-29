"""网络侧观察：挖矿端口、矿池域名、外网暴露面、连接历史台账."""

from __future__ import annotations

import json
import os
import re
import socket
import time
from datetime import datetime

from . import ioc
from .util import Logger, data_root, run_cmd

# 高置信度挖矿端口（Stratum 及主流矿池常用）
MINING_PORTS = {
    7049: ("Quantus (QTC) / Kryptex", "high"),
    7047: ("Quantus (QTC)", "medium"),
    7048: ("Quantus (QTC)", "medium"),
    7050: ("Quantus (QTC)", "medium"),
    45700: ("Kryptex 矿池", "high"),
    45560: ("Kryptex 矿池", "high"),
    3357: ("矿池常用端口", "high"),
    3333: ("Stratum 常用端口", "high"),
    3334: ("Stratum 常用端口", "high"),
    3335: ("Stratum 常用端口", "high"),
    3336: ("Stratum 常用端口", "high"),
    4444: ("Stratum 常用端口", "high"),
    5555: ("Stratum 常用端口", "high"),
    5556: ("Stratum 常用端口", "high"),
    7777: ("Stratum 常用端口", "high"),
    9999: ("Stratum 常用端口", "high"),
    14433: ("矿池常用端口", "medium"),
    14444: ("矿池常用端口", "high"),
    20000: ("矿池常用端口", "medium"),
    30000: ("矿池常用端口", "medium"),
    40000: ("矿池常用端口", "medium"),
    8333: ("门罗/比特币系常用端口", "medium"),
    9333: ("矿池常用端口", "medium"),
    10001: ("矿池常用端口", "medium"),
    10002: ("矿池常用端口", "medium"),
    8008: ("矿池备用端口", "medium"),
}

# 矿池 / 挖矿域名关键词（用于 DNS 缓存与命令行判断）
POOL_DOMAIN_PATTERNS = (
    "kryptex", "quantus", "qtc-", "-qtc", "pearlhash", "2miners",
    "nanopool", "ethermine", "herominers", "woolypooly", "hiveon",
    "nicehash", "f2pool", "antpool", "viabtc", "poolin", "miningpoolhub",
    "supportxmr", "moneroocean", "hashvault", "c3pool", "flexpool",
)

# 这些端口若对 0.0.0.0 监听，属于明显的入站暴露
DEFAULT_WINDOWS_PORTS = {445, 135, 139}

EXPOSED_INBOUND_PORTS = {
    3389: "远程桌面 RDP",
    445: "SMB 文件共享",
    135: "RPC",
    139: "NetBIOS",
    5985: "WinRM HTTP",
    5986: "WinRM HTTPS",
    5900: "VNC",
    22: "SSH",
    21: "FTP",
    23: "Telnet",
    1433: "SQL Server",
    3306: "MySQL",
    6379: "Redis",
    9200: "Elasticsearch",
    11211: "Memcached",
    27017: "MongoDB",
}


def parse_netstat() -> list[dict]:
    """解析 netstat -ano，返回 TCP 连接列表。"""
    rc, out, _ = run_cmd(["netstat", "-ano", "-p", "TCP"])
    rows = []
    for line in (out or "").splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[0].upper() != "TCP":
            continue
        local, remote, state, pid = parts[1], parts[2], parts[3], parts[4]
        if not pid.isdigit():
            continue
        rows.append({
            "local": local, "remote": remote, "state": state.upper(),
            "pid": int(pid), "lport": _port(local), "rport": _port(remote),
        })
    return rows


def _port(addr: str) -> int:
    try:
        return int(addr.rsplit(":", 1)[1])
    except Exception:
        return 0


def _split_host(addr: str) -> str:
    """'1.2.3.4:443' / '[::1]:443' -> 主机部分"""
    if addr.startswith("["):
        return addr[1:].split("]")[0]
    return addr.rsplit(":", 1)[0]


def collect(processes: list[dict], logger: Logger) -> dict:
    conns = parse_netstat()
    procs = {p.get("ProcessId"): p for p in processes or []}
    for c in conns:
        p = procs.get(c["pid"]) or {}
        c["process"] = p.get("Name") or ""
        c["process_path"] = p.get("ExecutablePath") or ""
        c["process_cmd"] = p.get("CommandLine") or ""
    return {"connections": conns, "processes": procs}


def mining_hits(snapshot: dict) -> list[dict]:
    """当前连接/监听里命中挖矿端口的记录。"""
    hits = []
    for c in snapshot["connections"]:
        state = c["state"]
        if state == "LISTENING":
            info = MINING_PORTS.get(c["lport"])
            if info:
                hits.append({**c, "match_lport": info, "direction": "listen"})
            continue
        info = MINING_PORTS.get(c["rport"])
        # 只统计活跃连接：TIME_WAIT 等状态的 PID 常为 0，会造成“未知进程”误报
        if info and state in ("ESTABLISHED", "SYN_SENT") and c.get("pid"):
            hits.append({**c, "match_rport": info, "direction": "outbound"})
    return hits



def is_suspicious_miner_connection(hit: dict) -> bool:
    """来自伪装目录、或进程名不是已知矿工的挖矿连接，视为可疑。"""
    path = (hit.get("process_path") or "").lower()
    name = (hit.get("process") or "").lower()
    if any(p in path for p in ioc.SUSPICIOUS_PATH_PATTERNS):
        return True
    if name in ioc.MINER_PROCESS_NAMES:
        return False
    return True

def dns_cache_hits(logger: Logger, needles) -> list[str]:
    """从 DNS 缓存里找含指定子串的记录名称。"""
    rc, out, _ = run_cmd(["ipconfig", "/displaydns"], timeout=45)
    if not out:
        return []
    names = set()
    for line in out.splitlines():
        low = line.lower()
        if "record name" in low or "记录名称" in low:
            value = line.split(":", 1)[-1].strip()
            if value and any(p in value.lower() for p in needles):
                names.add(value)
    return sorted(names)


def dns_pool_hits(logger: Logger) -> list[str]:
    """从 DNS 缓存里找矿池域名。"""
    return dns_cache_hits(logger, POOL_DOMAIN_PATTERNS)


def dns_armorsteal_hits(logger: Logger) -> list[str]:
    """从 DNS 缓存里找假 OpenSpeedy / Armorsteal 的 C2 域名。"""
    return dns_cache_hits(logger, ioc.ARMORSTEAL_DOMAINS + ioc.ARMORSTEAL_URL_PATTERNS)


def cmdline_pool_hits(processes: list[dict]) -> list[dict]:
    hits = []
    for p in processes or []:
        cmd = (p.get("CommandLine") or "")
        low = cmd.lower()
        if not low:
            continue
        if any(pat in low for pat in ("-o stratum", "stratum+tcp", "stratum+ssl", "pearlhash", "quantus")):
            hits.append({
                "pid": p.get("ProcessId"),
                "name": p.get("Name"),
                "path": p.get("ExecutablePath"),
                "cmd": cmd,
            })
    return hits


# --------------------------------------------------------------------------- 台账

def ledger_path() -> str:
    d = os.path.join(data_root(), "data")
    os.makedirs(d, exist_ok=True)
    return os.path.join(d, "connections.jsonl")


def record_history(hits: list[dict], logger: Logger) -> None:
    """把命中的挖矿端口连接写入本地台账（用于“连接记录”回溯）。"""
    if not hits:
        return
    path = ledger_path()
    seen = set()
    try:
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    try:
                        row = json.loads(line)
                    except Exception:
                        continue
                    seen.add((row.get("remote"), row.get("rport"), row.get("pid")))
    except Exception:
        pass
    stamp = datetime.now().isoformat(timespec="seconds")
    added = 0
    try:
        with open(path, "a", encoding="utf-8") as f:
            for h in hits:
                remote = _split_host(h.get("remote") or "")
                key = (remote + ":" + str(h.get("rport") or h.get("lport")), h.get("rport") or h.get("lport"), h.get("pid"))
                if key in seen:
                    continue
                f.write(json.dumps({
                    "time": stamp, "remote": remote,
                    "port": h.get("rport") or h.get("lport"),
                    "direction": h.get("direction"),
                    "pid": h.get("pid"),
                    "process": h.get("process"),
                    "process_path": h.get("process_path"),
                }, ensure_ascii=False) + "\n")
                added += 1
    except Exception as exc:
        logger.warn(f"写入连接台账失败：{exc}")
    if added:
        logger.info(f"连接台账新增 {added} 条记录")


def history(logger: Logger, limit: int = 30) -> list[dict]:
    path = ledger_path()
    if not os.path.exists(path):
        return []
    rows = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except Exception:
                    continue
                if not row.get("pid"):
                    continue
                rows.append(row)
    except Exception:
        return []
    return rows[-limit:]


# --------------------------------------------------------------------------- 暴露面

def internet_reachable(timeout: float = 2.0) -> bool:
    for host, port in (("1.1.1.1", 443), ("8.8.8.8", 53), ("www.microsoft.com", 443)):
        try:
            s = socket.create_connection((host, port), timeout=timeout)
            s.close()
            return True
        except Exception:
            continue
    return False


def firewall_state() -> dict:
    rc, out, _ = run_cmd(["netsh", "advfirewall", "show", "allprofiles", "state"], timeout=30)
    result = {"domain": "", "private": "", "public": "", "raw": (out or "")[:800]}
    current = None
    for line in (out or "").splitlines():
        s = line.strip()
        low = s.lower()
        if low.startswith("domain profile") or "域配置文件" in s:
            current = "domain"
        elif low.startswith("private profile") or "专用配置文件" in s:
            current = "private"
        elif low.startswith("public profile") or "公用配置文件" in s:
            current = "public"
        elif current and ("state" in low or "状态" in s):
            result[current] = "ON" if ("on" in low.split() or "启用" in s) else "OFF"
            current = None
    return result


def exposure(snapshot: dict, logger: Logger) -> dict:
    """评估本机外网暴露风险。"""
    conns = snapshot["connections"]
    listeners = [c for c in conns if c["state"] == "LISTENING"]
    exposed = []
    for c in listeners:
        host = _split_host(c["local"])
        if host not in ("0.0.0.0", "::", "[::]"):
            continue
        if c["lport"] in EXPOSED_INBOUND_PORTS:
            exposed.append({
                "port": c["lport"],
                "name": EXPOSED_INBOUND_PORTS[c["lport"]],
                "pid": c["pid"],
                "process": c.get("process") or "",
            })
    # 445/135/139 是 Windows 默认监听，只有在防火墙关闭时才算真正的暴露
    remote_access = [e for e in exposed if e["port"] not in DEFAULT_WINDOWS_PORTS]
    default_listeners = [e for e in exposed if e["port"] in DEFAULT_WINDOWS_PORTS]
    internet = internet_reachable()
    fw = firewall_state()
    fw_off = [k for k in ("domain", "private", "public") if fw.get(k) == "OFF"]
    mining = mining_hits(snapshot)
    suspicious_mining = [h for h in mining if is_suspicious_miner_connection(h)]
    fw_off_any = bool(fw_off)

    if internet and (suspicious_mining or remote_access):
        risk = "high"
    elif internet and fw_off_any:
        risk = "medium"
    elif internet:
        risk = "low"
    else:
        risk = "none"

    notes = []
    if internet:
        notes.append("可直连外网（矿池连接与密钥外传通道开放）")
    else:
        notes.append("当前无法直连外网（出境受限，外传风险降低）")
    if remote_access:
        notes.append("远程访问端口暴露：" + "、".join(f"{e['name']}:{e['port']}" for e in remote_access))
    if default_listeners:
        notes.append("系统默认监听：" + "、".join(f"{e['name']}:{e['port']}" for e in default_listeners)
                     + ("（防火墙已关闭，风险升高）" if fw_off_any else "（防火墙开启，风险可控）"))
    if fw_off:
        notes.append("防火墙已关闭的配置文件：" + "、".join(fw_off))
    if mining:
        notes.append(f"检测到 {len(mining)} 条挖矿端口连接"
                     + (f"（其中 {len(suspicious_mining)} 条来自非预期进程）" if suspicious_mining else "（均来自已知矿工程序）"))

    return {
        "internet": internet,
        "exposed": exposed,
        "remote_access": remote_access,
        "default_listeners": default_listeners,
        "firewall": fw,
        "firewall_off": fw_off,
        "mining": mining,
        "suspicious_mining": suspicious_mining,
        "risk": risk,
        "notes": notes,
    }
