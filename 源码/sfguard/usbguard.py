# -*- coding: utf-8 -*-
"""USB / 可移动存储与外设检查：U 盘寄生、离线重装感染面、可编程设备.

设计原则
--------
1. **只读**：本模块只读取卷、文件属性与设备枚举结果，不写入任何内容。
2. **不自动删 U 盘文件**：除「哈希命中已知恶意样本」与「木马专有文件名」外，
   其余发现只提示、不自动隔离，避免把用户自己的安装盘/工具盘误清。
3. **区分事实与推断**：枚举到的设备、文件是事实；「可编程键盘可能回写」
   属于风险推断，写在描述里而不是标题里。
"""

from __future__ import annotations

import os
import re
import time

from . import ioc
from .util import Logger, human_size, now_iso, ps_json, sha256_file

CAT_USB = "外设"

PE_EXTS = {".exe", ".scr", ".pif", ".com", ".dll", ".sys", ".cpl"}
SCRIPT_EXTS = {".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".hta", ".wsf"}
LINK_EXTS = {".lnk", ".url"}
EXEC_EXTS = PE_EXTS | SCRIPT_EXTS | {".msi"}

# 离线重装 / PE 工具盘的敏感落点（相对卷根）
OFFLINE_VECTORS = {
    r"sources\$oem$": ("Windows 安装源的 $OEM$ 目录", "安装阶段会自动执行其中的脚本与驱动，"
                                              "被改过后可在重装/恢复时重新投放"),
    r"sources\setupcomplete.cmd": ("Windows 安装完成脚本 SetupComplete.cmd",
                                   "系统安装最后一步自动执行，常被用于离线植入"),
    r"sources\unattend.xml": ("无人值守应答文件 unattend.xml", "可注入首次登录脚本或驱动"),
    r"autounattend.xml": ("无人值守应答文件 autounattend.xml", "U 盘根目录应答文件会被安装程序自动读取"),
    r"unattend.xml": ("无人值守应答文件 unattend.xml", "可注入首次登录脚本或驱动"),
}

BAD_NAME_MARKERS = (
    "runtimebroker6a2d", "ntsvcf753", "pearlhash", "wsc.ps1", "wsc.cmd",
    "ddu-18.1.6.0", "sqlsetupbootstrapper",
)

MAX_FILES = 20000
MAX_HASH_BYTES = 128 * 1024 * 1024
EXFAT_MAX_FILES = 50000
EXFAT_MAX_DEPTH = 4
ANDROID_INSTALLER_EXTS = {".apk", ".apks", ".xapk"}
MIN_GAP_BYTES = 16 * 1024 * 1024


def _is_exfat_volume(vol: dict) -> bool:
    return str(vol.get("fs") or "").strip().lower() == "exfat"


# --------------------------------------------------------------------------- 采集

def _ps_volumes() -> list[dict]:
    """列出可移动卷 + USB 外置硬盘卷。"""
    script = r"""
$seen = @{}
$out = @()
try {
  foreach ($l in @(Get-CimInstance Win32_LogicalDisk -ErrorAction SilentlyContinue |
                   Where-Object { $_.DriveType -eq 2 -and $_.DeviceID })) { $seen[$l.DeviceID] = $true }
  foreach ($d in @(Get-CimInstance Win32_DiskDrive -ErrorAction SilentlyContinue |
                   Where-Object { $_.InterfaceType -eq 'USB' -or $_.MediaType -match 'Removable|External' })) {
    try {
      foreach ($p in @(Get-CimAssociatedInstance -InputObject $d -ResultClassName Win32_DiskPartition -ErrorAction SilentlyContinue)) {
        foreach ($l in @(Get-CimAssociatedInstance -InputObject $p -ResultClassName Win32_LogicalDisk -ErrorAction SilentlyContinue)) {
          if ($l.DeviceID) { $seen[$l.DeviceID] = $true }
        }
      }
    } catch {}
  }
} catch {}
foreach ($k in @($seen.Keys)) {
  $l = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$k'" -ErrorAction SilentlyContinue
  if ($l) {
    $dirty = $null
    try {
      $vv = Get-CimInstance Win32_Volume -Filter "DriveLetter='$k'" -ErrorAction SilentlyContinue
      if ($vv -and $vv.DirtyBit -ne $null) { $dirty = [bool]$vv.DirtyBit }
    } catch {}
    $out += [pscustomobject]@{
      letter = $l.DeviceID; label = [string]$l.VolumeName; fs = [string]$l.FileSystem;
      size = [double]$l.Size; free = [double]$l.FreeSpace; dirty = $dirty
    }
  }
}
if ($out.Count -gt 0) { $out | ConvertTo-Json -Compress } else { '[]' }
"""
    data = ps_json(script, timeout=60)
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        return []
    return [d for d in data if isinstance(d, dict) and d.get("letter")]


def _ps_devices() -> list[dict]:
    """列出 USB 设备的 Class / 名称 / 父设备，用于识别复合设备。"""
    script = r"""
$out = @()
try {
  foreach ($d in @(Get-CimInstance Win32_PnPEntity -ErrorAction SilentlyContinue |
                   Where-Object { $_.PNPDeviceID -match '^(USB|USBSTOR)\\' })) {
    $out += [pscustomobject]@{
      cls = [string]$d.Class; name = [string]$d.Name;
      pnp = [string]$d.PNPDeviceID; parent = [string]$d.Parent;
      mfr = [string]$d.Manufacturer; status = [string]$d.Status
    }
  }
} catch {}
if ($out.Count -gt 0) { $out | ConvertTo-Json -Compress } else { '[]' }
"""
    data = ps_json(script, timeout=60)
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        return []
    return [d for d in data if isinstance(d, dict)]


def _ps_disk_layout() -> list[dict]:
    """USB 磁盘的分区布局：计算分区之间的未分配空间（只读，用 Get-Disk/Get-Partition）。"""
    script = r"""
$out = @()
try {
  $disks = @(Get-Disk -ErrorAction SilentlyContinue | Where-Object { $_.BusType -eq 'USB' -or $_.InterfaceType -eq 'USB' })
  foreach ($d in $disks) {
    try {
      $parts = @(Get-Partition -DiskNumber $d.Number -ErrorAction SilentlyContinue | Sort-Object Offset)
      $gaps = @()
      $cursor = [double]0
      foreach ($p in $parts) {
        $o = [double]$p.Offset; $sz = [double]$p.Size
        if ($o -gt $cursor + 1048576) { $gaps += [pscustomobject]@{ start = $cursor; size = ($o - $cursor) } }
        if ($o + $sz -gt $cursor) { $cursor = $o + $sz }
      }
      $total = [double]$d.Size
      if ($total -gt $cursor + 1048576) { $gaps += [pscustomobject]@{ start = $cursor; size = ($total - $cursor) } }
      $sum = 0.0
      foreach ($g in $gaps) { $sum += [double]$g.size }
      $out += [pscustomobject]@{
        index = [int]$d.Number; model = [string]$d.FriendlyName; size = $total;
        gapBytes = $sum; gaps = @($gaps)
      }
    } catch {}
  }
} catch {}
if ($out.Count -gt 0) { $out | ConvertTo-Json -Compress -Depth 5 } else { '[]' }
"""
    data = ps_json(script, timeout=60)
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        return []
    return [d for d in data if isinstance(d, dict)]


# --------------------------------------------------------------------------- 解析

def parse_autorun(text: str) -> dict:
    """解析 autorun.inf 的关键字段（小写键）。"""
    fields: dict[str, str] = {}
    for line in (text or "").splitlines():
        m = re.match(r"\s*([A-Za-z_]+)\s*=\s*(.+?)\s*$", line)
        if m:
            fields[m.group(1).lower()] = m.group(2).strip().strip('"')
    return fields


def _is_double_extension(name: str) -> bool:
    low = name.lower()
    parts = low.split(".")
    if len(parts) < 3:
        return False
    # 形如 report.pdf.exe / photo.jpg.scr
    return ("." + parts[-1]) in EXEC_EXTS and ("." + parts[-2]) in {
        ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".jpeg", ".png", ".gif",
        ".txt", ".mp3", ".mp4", ".zip", ".rar", ".7z", ".html", ".htm", ".mp4",
    }


def _find_composite_devices(devices: list[dict]) -> list[dict]:
    """同一父设备下同时出现「键盘类」与「存储类」子设备 → 复合设备。"""
    by_parent: dict[str, list[dict]] = {}
    for d in devices:
        p = (d.get("parent") or "").strip()
        if p:
            by_parent.setdefault(p.lower(), []).append(d)
    hits = []
    for parent, kids in by_parent.items():
        storage = [k for k in kids
                   if (k.get("cls") or "") in ("DiskDrive", "Volume")
                   or "usbstore" in (k.get("pnp") or "").lower()]
        kbd = [k for k in kids
               if (k.get("cls") or "") in ("Keyboard", "HIDClass", "Mouse")
               or "keyboard" in (k.get("name") or "").lower()]
        if storage and kbd:
            hits.append({"parent": parent, "kids": kids, "storage": storage, "kbd": kbd})
    return hits


# --------------------------------------------------------------------------- 扫描

def _scan_volume(vol: dict, logger: Logger, quick: bool = False,
                 root_override: str | None = None) -> tuple[list[dict], dict]:
    letter = str(vol.get("letter") or "").rstrip("\\:")
    letter_disp = (letter + ":") if letter else "U盘"
    root = root_override or (letter + "\\")
    if not root.endswith("\\"):
        root += "\\"
    findings: list[dict] = []
    stats = {"files": 0, "pe": 0, "scripts": 0}
    fs = str(vol.get("fs") or "").strip()
    exfat = fs.lower() == "exfat"
    max_depth = EXFAT_MAX_DEPTH if exfat else 2
    max_files = EXFAT_MAX_FILES if exfat else MAX_FILES
    if not os.path.isdir(root):
        return findings, stats

    def lowrel(path: str) -> str:
        return os.path.relpath(path, root).lower().replace("/", "\\")

    def add(**kw):
        findings.append(kw)

    oem_files = 0
    stack = [(root, 0)]
    while stack:
        cur, depth = stack.pop()
        try:
            entries = list(os.scandir(cur))
        except OSError:
            continue
        for e in entries:
            if stats["files"] >= max_files:
                break
            try:
                is_dir = e.is_dir(follow_symlinks=False)
            except OSError:
                continue
            if is_dir:
                rel_dir = lowrel(e.path).rstrip("\\")
                for key, (title, why) in OFFLINE_VECTORS.items():
                    k = key.replace("/", "\\").lower().rstrip("\\")
                    if k.endswith("$oem$") and rel_dir == k:
                        add(id=f"usb-oem-{letter or 'x'}", severity="high", category=CAT_USB,
                            title=f"U 盘存在可被重装利用的目录：{letter_disp}\\{key}",
                            detail=f"{title}。{why}。若这不是你自己放的，建议先备份数据后清空该目录，"
                                   "并检查安装镜像/PE 是否被改过。",
                            evidence=f"路径: {e.path}", fixable=False)
                if depth < max_depth and not e.name.startswith(".") and e.name.lower() != "$recycle.bin":
                    stack.append((e.path, depth + 1))
                continue

            stats["files"] += 1
            name = e.name
            nl = name.lower()
            ext = os.path.splitext(nl)[1]
            rel = lowrel(e.path)
            path = e.path

            # 根目录 autorun.inf
            if depth == 0 and nl == "autorun.inf":
                try:
                    txt = open(path, "r", encoding="utf-8", errors="ignore").read(4096)
                except OSError:
                    txt = ""
                fields = parse_autorun(txt)
                target = fields.get("open") or fields.get("shellexecute") or ""
                sev = "high" if (target and os.path.splitext(target.lower())[1] in EXEC_EXTS) else "medium"
                detail = ("U 盘根目录存在 autorun.inf。Windows 默认不会自动执行，但把它指向的程序/脚本"
                          "复制出来双击很常见，属于典型「寄生」痕迹。")
                if target:
                    detail += f" 其 open/shellexecute 指向：{target}"
                add(id=f"usb-autorun-{letter or 'x'}", severity=sev, category=CAT_USB,
                    title=f"U 盘根目录发现 autorun.inf（{letter_disp}）",
                    detail=detail, evidence=f"路径: {path}\n解析: {fields or '（无法解析）'}",
                    fixable=False)
                continue

            # $OEM$ 内部的脚本/可执行文件（安装阶段自动执行）
            if rel.startswith("sources\\$oem$\\") and (ext in PE_EXTS or ext in SCRIPT_EXTS):
                oem_files += 1
                if oem_files <= 5:
                    add(id=f"usb-oemfile-{letter or 'x'}-{oem_files}", severity="high",
                        category=CAT_USB,
                        title=f"U 盘 $OEM$ 目录内存在可执行文件/脚本：{name}",
                        detail="该文件会在 Windows 安装阶段被自动执行，是「重装后又被感染」的直接通道。",
                        evidence=f"路径: {path}", fixable=True, action="quarantine_path",
                        params={"path": path, "reason": "U 盘离线注入脚本"})
                continue

            # 文件级离线重装向量
            for key, (title, why) in OFFLINE_VECTORS.items():
                if rel == key.replace("/", "\\").lower():
                    add(id=f"usb-unattend-{letter or 'x'}-{nl}", severity="high", category=CAT_USB,
                        title=f"U 盘存在离线安装注入文件：{title}",
                        detail=f"{why}。若这不是你自己准备的安装盘内容，建议立即备份数据，"
                               "并重新制作安装 U 盘/PE。",
                        evidence=f"路径: {path}", fixable=False)
                    break

            # 木马专有文件名（任意深度，轻量判断）
            if nl in ioc.BAD_PROCESS_NAMES or nl in ioc.SUSPICIOUS_FILE_NAMES \
                    or any(m in nl for m in BAD_NAME_MARKERS):
                digest = None
                if ext in PE_EXTS | {".zip", ".ps1", ".cmd", ".bat", ".js", ".vbs"}:
                    try:
                        if os.path.getsize(path) <= MAX_HASH_BYTES:
                            digest = sha256_file(path)
                    except OSError:
                        digest = None
                add(id=f"usb-badname-{letter or 'x'}-{nl}",
                    severity="critical" if digest in ioc.KNOWN_HASHES else "high",
                    category=CAT_USB, title=f"U 盘出现木马专有文件名：{name}",
                    detail="该文件名属于本次「假 DDU + 珍珠病毒」家族。U 盘上出现它，说明这台设备"
                           "曾被当作投放介质，接回任何电脑前都应先隔离。",
                    evidence=f"路径: {path}" + (f"\nSHA-256: {digest}" if digest else ""),
                    fixable=True, action="quarantine_path",
                    params={"path": path, "reason": f"U 盘木马文件 {name}"})
                continue

            # Android 安装包：车机从 U 盘装应用的常见场景（重点针对 exFAT）
            if exfat and ext in ANDROID_INSTALLER_EXTS:
                digest = None
                try:
                    if os.path.getsize(path) <= MAX_HASH_BYTES:
                        digest = sha256_file(path)
                except OSError:
                    pass
                add(id=f"usb-android-{letter or 'x'}-{nl}", severity="medium", category=CAT_USB,
                    title=f"U 盘存在 Android 安装包：{name}",
                    detail="部分车机 / 车机屏可以从 U 盘直接安装应用。来源不明的 APK 不要装到车机上；"
                           "若不是你自己准备的文件，建议先确认来源或隔离。",
                    evidence=f"路径: {path}\nSHA-256: {digest or '（未计算）'}",
                    fixable=False)
                continue

            # PE / 脚本 / 快捷方式
            if ext in PE_EXTS or ext in SCRIPT_EXTS or ext in LINK_EXTS:
                is_root = depth == 0
                hidden = False
                try:
                    st = os.stat(path)
                    attrs = getattr(st, "st_file_attributes", 0)
                    hidden = bool(attrs & 0x2) or bool(attrs & 0x4)
                except OSError:
                    pass
                flagged = False

                if hidden and (ext in PE_EXTS or ext in SCRIPT_EXTS):
                    add(id=f"usb-hidden-{letter or 'x'}-{nl}", severity="medium", category=CAT_USB,
                        title=f"U 盘存在隐藏的可执行文件/脚本：{name}",
                        detail="隐藏属性 + 可执行后缀是「寄生」的常见组合，正常人不会把脚本设成隐藏。"
                               "请先确认来源，再决定是否隔离。",
                        evidence=f"路径: {path}", fixable=False)
                    flagged = True
                if _is_double_extension(name):
                    add(id=f"usb-double-{letter or 'x'}-{nl}", severity="medium", category=CAT_USB,
                        title=f"U 盘存在双扩展名文件：{name}",
                        detail="形如「文档.pdf.exe」的双扩展名用于伪装文件类型，请勿直接双击。",
                        evidence=f"路径: {path}", fixable=False)
                    flagged = True

                if ext in PE_EXTS or ext in SCRIPT_EXTS:
                    if ext in PE_EXTS:
                        stats["pe"] += 1
                    else:
                        stats["scripts"] += 1
                    digest = None
                    try:
                        if os.path.getsize(path) <= MAX_HASH_BYTES:
                            digest = sha256_file(path)
                    except OSError:
                        pass
                    info = ioc.KNOWN_HASHES.get(digest or "")
                    if info:
                        add(id=f"usb-badhash-{letter or 'x'}-{nl}", severity="critical", category=CAT_USB,
                            title=f"U 盘文件哈希命中已知恶意样本：{info[0]}",
                            detail=info[1],
                            evidence=f"路径: {path}\nSHA-256: {digest}\n大小: {human_size(os.path.getsize(path))}",
                            fixable=True, action="quarantine_path",
                            params={"path": path, "reason": f"U 盘已知恶意样本 {info[0]}"})
                        continue
                    if is_root and not flagged:
                        add(id=f"usb-rootexe-{letter or 'x'}-{nl}", severity="low", category=CAT_USB,
                            title=f"U 盘根目录存在可执行文件/脚本：{name}",
                            detail="U 盘根目录放 exe/脚本，是「双击即中招」最常见的载体；也可能是你"
                                   "自己放的工具。请核对来源后再决定是否保留。",
                            evidence=f"路径: {path}\nSHA-256: {digest or '（未计算）'}",
                            fixable=False)
                    elif depth == 1 and ext == ".sys":
                        add(id=f"usb-drv-{letter or 'x'}-{nl}", severity="medium", category=CAT_USB,
                            title=f"U 盘存在驱动文件：{name}",
                            detail="带存储的 U 盘里放驱动，在重装/恢复系统时可能被自动加载；"
                                   "若不是你准备的驱动包，建议隔离后再插入其他电脑。",
                            evidence=f"路径: {path}\nSHA-256: {digest or '（未计算）'}",
                            fixable=False)
                continue

    if exfat:
        add(id=f"usb-exfat-{letter or 'x'}", severity="info", category=CAT_USB,
            title=f"exFAT 存储卷：{letter_disp}（{vol.get('label') or '无卷标'}）",
            detail=("exFAT 没有权限控制与操作日志，Windows / macOS / Linux / 车机 / 行车记录仪都能读写，"
                    "适合做跨设备「摆渡」介质。本次已对 exFAT 卷做更深层扫描（最多 %d 层）。"
                    "建议：车机 / 记录仪 U 盘专盘专用，不与家用电脑混插。" % max_depth),
            evidence=f"文件系统: exFAT\n卷标: {vol.get('label') or '无卷标'}\n扫描文件数: {stats['files']}",
            fixable=False)

    label = vol.get("label") or "无卷标"
    try:
        size_s = human_size(vol.get("size") or 0)
        free_s = human_size(vol.get("free") or 0)
    except Exception:
        size_s = free_s = "未知"
    logger.info(f"U 盘 {letter_disp} 文件系统={fs or '?'} 卷标={label} 容量={size_s} 可用={free_s} "
                f"扫描文件 {stats['files']} 个（PE {stats['pe']} / 脚本 {stats['scripts']}）")
    return findings, stats


def check_usb(logger: Logger, quick: bool = False) -> tuple[list[dict], dict]:
    """扫描所有 USB 存储卷与 USB 设备，返回 (findings, summary)。"""
    findings: list[dict] = []
    summary = {
        "volumes": [], "devices": 0, "files": 0, "findings": 0,
        "checked_at": now_iso(), "errors": [],
    }
    try:
        volumes = _ps_volumes()
    except Exception as exc:
        volumes = []
        summary["errors"].append(f"卷枚举失败：{exc}")
        logger.warn(f"U 盘卷枚举失败：{exc}")
    try:
        devices = _ps_devices()
    except Exception as exc:
        devices = []
        summary["errors"].append(f"设备枚举失败：{exc}")
        logger.warn(f"USB 设备枚举失败：{exc}")

    try:
        layouts = _ps_disk_layout()
    except Exception as exc:
        layouts = []
        summary["errors"].append(f"磁盘布局读取失败：{exc}")
    summary["layouts"] = layouts
    summary["devices"] = len(devices)
    logger.info(f"U 盘/可移动卷：{len(volumes)} 个；USB 设备：{len(devices)} 个")

    # 复合设备（键盘 + 存储）
    for hit in _find_composite_devices(devices):
        names = "、".join((k.get("name") or "?") for k in hit["kids"][:6])
        findings.append(dict(
            id=f"usb-composite-{hit['parent'][:24]}", severity="medium", category=CAT_USB,
            title="发现同时具备键盘与存储接口的复合 USB 设备",
            detail="同一父设备下同时存在键盘/HID 与磁盘类子设备。这可能是带板载存储的可编程键盘、"
                   "带键盘功能的 U 盘，或伪装成键鼠的复合设备。此类设备在固件/配置层可能被写入"
                   "（如宏脚本、固件），也可能被用来做「接入即注入」。本项无法仅凭系统枚举证明被篡改，"
                   "请结合物理核对：是否是你认识的设备、有没有无故出现的新键鼠。",
            evidence=f"父设备: {hit['parent']}\n子设备: {names}",
            fixable=False,
        ))

    for vol in volumes:
        try:
            vf, stats = _scan_volume(vol, logger, quick=quick)
            findings.extend(vf)
            summary["volumes"].append({
                "letter": vol.get("letter"), "label": vol.get("label") or "",
                "size": vol.get("size") or 0, "free": vol.get("free") or 0,
                "files": stats.get("files", 0), "fs": vol.get("fs") or "",
                "dirty": bool(vol.get("dirty")),
            })
            summary["files"] += stats.get("files", 0)
            if vol.get("dirty"):
                letter_tag = str(vol.get("letter") or "").rstrip(":").replace("\\", "")
                findings.append(dict(
                    id=f"usb-dirty-{letter_tag or 'x'}", severity="medium", category=CAT_USB,
                    title=f"U 盘卷处于「脏」状态（未安全卸载）：{vol.get('letter') or ''}",
                    detail="上次可能未安全弹出，或文件系统存在错误。exFAT 没有日志，受损后可能出现文件异常，"
                           "也可能被用来藏匿文件。建议先备份数据，再用 chkdsk 等工具检查修复。",
                    evidence=f"卷: {vol.get('letter') or ''}  文件系统: {vol.get('fs') or '?'}  DirtyBit=True",
                    fixable=False))
        except Exception as exc:
            summary["errors"].append(f"{vol.get('letter')} 扫描失败：{exc}")
            logger.warn(f"U 盘 {vol.get('letter')} 扫描失败：{exc}")

    for lay in layouts:
        try:
            gap = float(lay.get("gapBytes") or 0)
        except Exception:
            gap = 0.0
        if gap < MIN_GAP_BYTES:
            continue
        gaps = lay.get("gaps") or []
        bits = []
        for g in gaps[:5]:
            try:
                bits.append(f"起始 {int(float(g.get('start', 0)))}，大小 {human_size(float(g.get('size', 0)))}")
            except Exception:
                pass
        findings.append(dict(
            id=f"usb-unallocated-{lay.get('index')}", severity="low", category=CAT_USB,
            title=f"USB 磁盘存在未分配空间（{human_size(gap)}）：{lay.get('model') or ''}",
            detail="分区之外的未分配空间没有盘符、资源管理器看不到，常规文件扫描也扫不到；"
                   "它可能被用来藏匿文件，也可能只是正常预留。若你不清楚它为什么存在，可先备份再用磁盘管理查看。",
            evidence="磁盘 %s，共 %s；未分配 %s：\n%s" % (
                lay.get("index"), human_size(float(lay.get("size") or 0)),
                human_size(gap), "\n".join(bits) or "（无法列出细节）"),
            fixable=False))

    # 设备清单（提示）：便于用户核对物理设备
    if devices:
        lines = []
        for d in devices[:40]:
            lines.append(f"[{d.get('cls') or '?'}] {d.get('name') or '?'}  "
                         f"({d.get('pnp') or ''})")
        findings.append(dict(
            id="usb-device-list", severity="info", category=CAT_USB,
            title=f"检测到 {len(devices)} 个 USB 设备（请核对是否都认识）",
            detail="如果其中有你不认识的键盘、网卡、存储或复合设备，建议物理拔除后再检查一次。"
                   "设备固件/描述符层面的篡改无法仅靠系统枚举确认，本项只做清单列举。",
            evidence="\n".join(lines), fixable=False,
        ))

    if volumes:
        lines = []
        for v in summary["volumes"]:
            lines.append(f"{v['letter']}  [{v.get('fs') or '?'}]  卷标={v['label'] or '无'}  "
                         f"容量={human_size(v['size'])}  可用={human_size(v['free'])}  "
                         f"文件数={v['files']}")
        findings.append(dict(
            id="usb-volume-list", severity="info", category=CAT_USB,
            title=f"检测到 {len(summary['volumes'])} 个可移动/USB 存储卷",
            detail="这些卷已按 U 盘规则检查（autorun.inf、离线安装注入、可疑文件、木马专有文件名）。"
                   "若某个卷不是你的，请先不要打开其中的可执行文件。",
            evidence="\n".join(lines), fixable=False,
        ))

    summary["findings"] = len(findings)
    return findings, summary


def _B(zh: str, en: str) -> str:
    try:
        from . import i18n
        return en if i18n.is_en() else zh
    except Exception:
        return zh


def build_env_check(summary: dict, findings: list[dict]) -> dict:
    """生成「环境自检」页的 U 盘条目（由 scanner 转成 EnvCheck）。"""
    vols = summary.get("volumes") or []
    sev = [f.get("severity") for f in findings]
    has_high = any(s in ("critical", "high") for s in sev)
    has_medium = any(s == "medium" for s in sev)
    if not vols and not summary.get("errors"):
        status = "ok"
        detail = _B("未检测到可移动/USB 存储卷。", "No removable/USB volumes detected.")
    elif has_high:
        status = "fail"
        detail = _B(
            f"检测到 {len(vols)} 个 USB 存储卷，发现 {len(findings)} 条相关项（含高危）。"
            "详见问题列表「外设」类；接入其他电脑前先隔离处理。",
            f"{len(vols)} USB volume(s), {len(findings)} related item(s) including high severity. "
            "See the Peripherals category; isolate before plugging into another PC.")
    elif has_medium:
        status = "warn"
        detail = _B(
            f"检测到 {len(vols)} 个 USB 存储卷，有 {len(findings)} 条需核对项。请确认是否为本人设备与本人文件。",
            f"{len(vols)} USB volume(s), {len(findings)} item(s) need review. "
            "Confirm the device and files are yours.")
    else:
        status = "ok"
        exn = sum(1 for v in vols if (v.get("fs") or "").lower() == "exfat")
        detail = _B(
            f"检测到 {len(vols)} 个 USB 存储卷（其中 exFAT {exn} 个），共扫描 {summary.get('files', 0)} 个文件，"
            "未发现 autorun.inf、离线安装注入文件或木马专有文件名。设备固件层风险需物理核对。",
            f"{len(vols)} USB volume(s) (exFAT: {exn}), {summary.get('files', 0)} file(s) scanned; no autorun.inf, "
            "offline-install injection or malware-specific names found. Firmware-level risk needs "
            "physical verification.")
    return {
        "key": "guard-usb",
        "name": _B("USB 存储设备（U 盘/可移动盘）", "USB storage (removable drives)"),
        "status": status, "detail": detail, "fix_label": "", "fix_action": "",
    }
