"""防护检查：环境基线 / 注册表修改 / 自安装记录 / Windows 许可 / 异常扫盘与密钥命中.

设计原则
--------
1. **只读**：本模块不修改任何东西，只产出 ``Scanner.add`` 的参数与 ``EnvCheck``。
2. **可修复**：能安全自动处置的项会带上 ``fixable/action/params``；涉及内核或
   系统关键组件的项会交给 ``Fixer`` 按"先保系统、后动内核"的顺序处理。
3. **不臆测**：扫盘与密钥命中区分"确认"与"疑似"，证据不足只降级提示，不谎报。
"""

from __future__ import annotations

import hashlib
import os
import re
import sys
import time

from . import ioc
from .util import (
    Logger,
    human_size,
    is_admin,
    now_iso,
    ps_json,
    reg_delete_tree,
    reg_delete_value,
    reg_list_subkeys,
    reg_list_values,
    reg_read,
    reg_write,
    run_cmd,
    run_ps,
)

CAT_GUARD = "防护"
CAT_INSTALL = "自安装"
CAT_LICENSE = "许可"
CAT_KEYS = "密钥"

def _B(zh: str, en: str) -> str:
    """按当前界面语言返回文案。"""
    try:
        from . import i18n
        return en if i18n.is_en() else zh
    except Exception:
        return zh


HKLM = 0x80000002
HKCU = 0x80000001

WINLOGON = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
APPMGR_WINDOWS = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows"
IFEO = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
IFEO_WOW = r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
SESSION_MANAGER = r"SYSTEM\CurrentControlSet\Control\Session Manager"
SERVICES = r"SYSTEM\CurrentControlSet\Services"
CURRENT_VERSION = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"

USER_WRITABLE_MARKERS = (
    "\\appdata\\",
    "\\temp\\",
    "\\downloads\\",
    "\\desktop\\",
    "\\documents\\",
    "\\users\\public\\",
    "$recycle.bin",
)

# 大量读盘但通常合法的进程（仍会列出，只是不升级为异常）
HEAVY_READER_WHITELIST = {
    "msmpeng", "nissrv", "searchindexer", "searchprotocolhost", "searchfilterhost",
    "trustedinstaller", "tiworker", "svchost", "system", "registry", "memory compression",
    "vmtoolsd", "vssvc", "wmiprvse", "defrag", "dfrgui", "compattelrunner",
    "nvbroadcastcontainer", "nvcontainer", "onedrive", "dropbox", "baidunetdisk",
    "steam", "steamwebhelper", "epicgameslauncher", "weixin", "wechatappex", "qq", "tim",
    "dingtalk", "wpscloudsvr", "wps", "et", "chrome", "msedge", "firefox", "code",
    "python", "pythonw", "powershell", "pwsh", "node", "deepseek harness", "explorer",
    "ledevmon", "lztray", "jainyingprotray", "jianyingprotray", "sgtool", "securityhealthsystray",
}

SYSTEM_PROC_NAMES = {
    "system", "registry", "memory compression", "idle", "smss.exe", "csrss.exe",
    "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe", "svchost.exe",
    "_total", "idle",
}


def _looks_user_writable(path: str) -> bool:
    p = "\\" + (path or "").lower().replace("/", "\\").strip("\\")
    return any(m in p for m in USER_WRITABLE_MARKERS)


def _norm(p) -> str:
    return str(p or "").strip().strip('"').strip()


def _cmd_target(image_path: str) -> str:
    """从 ImagePath 里取出真实可执行/驱动路径（先展开环境变量，再剥参数）。"""
    s = _norm(image_path)
    if not s:
        return ""
    sysroot = os.environ.get("SystemRoot", r"C:\Windows")
    s = re.sub(r"^\\SystemRoot\\", lambda _m: sysroot + "\\", s, flags=re.I)
    s = re.sub(r"^\\\?\?\\", "", s)
    s = os.path.expandvars(s)
    m = re.search(r'"([^"]+\.(?:exe|sys|dll))"', s, re.I)
    if m:
        s = m.group(1)
    else:
        m = re.match(r"^([A-Za-z]:\\.*?\.(?:exe|sys|dll))", s, re.I)
        if m:
            s = m.group(1)
    s = os.path.expandvars(s)
    return s if re.match(r"^[A-Za-z]:\\", s) else ""


# --------------------------------------------------------------------------- 注册表

def check_registry(logger: Logger, snap=None) -> list[dict]:
    """注册表修改：登录劫持、AppInit、IFEO、BootExecute、服务/驱动落点。"""
    out: list[dict] = []

    # 1) Winlogon Shell / Userinit
    shell = _norm(reg_read(HKLM, WINLOGON, "Shell"))
    if shell and shell.lower() != "explorer.exe":
        out.append(dict(
            id="guard-winlogon-shell", severity="critical", category=CAT_GUARD,
            title=_B("Winlogon Shell 被改写（每次登录都会执行）", "Winlogon Shell was rewritten (runs at every logon)"),
            detail="Shell 决定了桌面外壳程序，被改写后恶意程序可随登录自动运行并长期驻留。",
            evidence=f"HKLM\\{WINLOGON}\\Shell = {shell}",
            fixable=True, action="restore_winlogon", params={"name": "Shell"},
        ))

    userinit = _norm(reg_read(HKLM, WINLOGON, "Userinit"))
    if userinit:
        extra = [x for x in re.findall(r"[^\s,]+\.exe", userinit, re.I)
                 if os.path.basename(x).lower() != "userinit.exe"]
        if extra:
            out.append(dict(
                id="guard-winlogon-userinit", severity="critical", category=CAT_GUARD,
                title=_B("Userinit 被追加了额外程序（登录即执行）", "Userinit has extra programs appended (runs at logon)"),
                detail="默认只应包含 userinit.exe；出现其他可执行文件说明被植入登录启动项。",
                evidence=f"HKLM\\{WINLOGON}\\Userinit = {userinit}",
                fixable=True, action="restore_winlogon", params={"name": "Userinit"},
            ))

    # 2) AppInit_DLLs
    for root_name, root in (("HKLM", HKLM), ("WOW6432", HKLM)):
        path = APPMGR_WINDOWS if root_name == "HKLM" else \
            r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows"
        dlls = _norm(reg_read(root, path, "AppInit_DLLs"))
        if dlls:
            out.append(dict(
                id=f"guard-appinit-{root_name}", severity="critical", category=CAT_GUARD,
                title=_B("AppInit_DLLs 注入（每个进程都会加载）", "AppInit_DLLs injection (loaded into every process)"),
                detail="AppInit_DLLs 会让指定 DLL 被注入到几乎所有用户态进程，是经典的全局劫持手法。",
                evidence=f"HKLM\\{path}\\AppInit_DLLs = {dlls}",
                fixable=True, action="clean_appinit", params={},
            ))

    # 3) IFEO Debugger
    for label, path in (("64", IFEO), ("32", IFEO_WOW)):
        for sub in reg_list_subkeys(HKLM, path):
            dbg = _norm(reg_read(HKLM, path + "\\" + sub, "Debugger"))
            if dbg:
                out.append(dict(
                    id=f"guard-ifeo-{label}-{sub}".lower(), severity="high", category=CAT_GUARD,
                    title=_B(f"IFEO 劫持：{sub} 被指定了调试器", f"IFEO hijack: {sub} has a debugger assigned"),
                    detail="Image File Execution Options 的 Debugger 会在目标程序启动时先执行指定命令，"
                           "常被用来劫持系统工具（如 taskmgr、regedit）或维持驻留。",
                    evidence=f"HKLM\\{path}\\{sub}\\Debugger = {dbg}",
                    fixable=True, action="delete_reg_value",
                    params={"hive": "HKLM", "sub": path + "\\" + sub, "name": "Debugger"},
                ))

    # 4) BootExecute
    be = reg_list_values(HKLM, SESSION_MANAGER).get("BootExecute")
    if isinstance(be, (list, tuple)):
        be_text = " ".join(str(x) for x in be if str(x).strip())
    else:
        be_text = _norm(be)
    allow = ("autocheck", "autochk", "*")
    extra = [t for t in re.split(r"[\s\x00]+", be_text)
             if t.strip() and not t.strip().lower().startswith(allow[0])
             and t.strip().lower() not in ("autochk", "*")]
    if extra:
        out.append(dict(
            id="guard-bootexecute", severity="high", category=CAT_GUARD,
            title=_B("BootExecute 被追加了启动期程序", "BootExecute has an extra boot-time program"),
            detail="BootExecute 在系统启动的会话管理器阶段执行，普通软件不应写入这里。",
            evidence=f"HKLM\\{SESSION_MANAGER}\\BootExecute = {be_text}",
            fixable=True, action="restore_bootexecute", params={},
        ))

    # 5) 服务 / 驱动落点
    out.extend(_check_service_binaries(logger))
    return out


def _check_service_binaries(logger: Logger) -> list[dict]:
    out: list[dict] = []
    subs = reg_list_subkeys(HKLM, SERVICES)
    checked = 0
    for name in subs:
        if checked >= 900:
            break
        checked += 1
        path = SERVICES + "\\" + name
        vals = reg_list_values(HKLM, path)
        image = vals.get("ImagePath")
        if not image:
            continue
        if name.lower() in ioc.KNOWN_SAFE_SERVICES:
            continue
        if any(m in (image or "").lower() for m in ioc.KNOWN_LEGIT_SERVICE_PATH_MARKERS):
            continue
        start = vals.get("Start")
        svc_type = vals.get("Type")
        target = _cmd_target(image)
        if not target:
            continue

        # ScreenConnect 后门：服务名伪装成版本号 / 镜像躲进 VC++ 2017 目录
        low_img = (image or "").lower()
        if name.lower() in ("14.16.27012.6",) or "screenconnect" in low_img or \
                "microsoft visual c++ 2017" in low_img:
            out.append(dict(
                id=f"guard-svc-screenconnect-{name}".lower(), severity="critical", category=CAT_GUARD,
                title=f"发现 ScreenConnect 远程控制后门：{name}",
                detail="服务名伪装成版本号、镜像藏在「Microsoft Visual C++ 2017」目录里。"
                       "这是 2026-11~12 假 DDU 攻击的远程入口，可远程执行任意命令并重新投放木马。",
                evidence=f"HKLM\\{path}\\ImagePath = {image}",
                fixable=True, action="disable_service",
                params={"name": name, "image": image},
            ))
            continue

        # 指向用户可写目录的服务/驱动：正常软件几乎不会这样做
        if _looks_user_writable(target):
            out.append(dict(
                id=f"guard-svc-userdir-{name}".lower(), severity="high", category=CAT_GUARD,
                title=_B(f"服务指向用户可写目录：{name}", f"Service points to a user-writable path: {name}"),
                detail="系统服务的可执行文件若位于 AppData/Temp/下载 等用户可写目录，"
                       "任何程序都能替换它并借服务权限执行代码。建议先禁用再核实。",
                evidence=f"HKLM\\{path}\\ImagePath = {image}",
                fixable=True, action="disable_service",
                params={"name": name, "image": image},
            ))
            continue

        # 孤儿服务：镜像文件已不存在
        if not os.path.exists(target):
            in_windows = target.lower().startswith(
                os.environ.get("SystemRoot", r"C:\Windows").lower())
            out.append(dict(
                id=f"guard-svc-orphan-{name}".lower(),
                severity="info" if in_windows else "low",
                category=CAT_GUARD,
                title=_B(f"孤儿服务（文件已不存在）：{name}", f"Orphan service (binary missing): {name}"),
                detail="服务注册项还在，但 ImagePath 指向的文件已被删除。这类残留会被安全软件"
                       "反复报错，也会掩盖真正的异常项。",
                evidence=f"HKLM\\{path}\\ImagePath = {image}\n缺失：{target}",
                fixable=not in_windows,
                action="" if in_windows else "delete_service_key",
                params={} if in_windows else {"name": name, "image": image,
                                              "start": start, "type": svc_type},
            ))

    # ScreenConnect 假 VC++ 目录（服务被清掉后目录可能仍在）
    for root in (os.environ.get("ProgramFiles(x86)", ""), os.environ.get("ProgramFiles", "")):
        if not root:
            continue
        d = os.path.join(root, "Microsoft Visual C++ 2017")
        if not os.path.isdir(d):
            continue
        try:
            names = os.listdir(d)
        except Exception:
            names = []
        if any(n.lower().startswith("screenconnect") for n in names) or \
                any(n.lower().endswith((".exe", ".dll")) for n in names):
            out.append(dict(
                id="guard-screenconnect-dir", severity="critical", category=CAT_GUARD,
                title=f"发现伪装成 VC++ 运行库的远程控制目录：{d}",
                detail="该目录实际是 ScreenConnect 远程控制客户端，攻击者可用其远程执行命令。"
                       "建议一键修复（隔离该目录）。",
                evidence=d + "\n" + "\n".join(names[:10]),
                fixable=True, action="quarantine_path",
                params={"path": d, "reason": "ScreenConnect 伪装目录"},
            ))
    return out


# --------------------------------------------------------------------------- 自安装记录

def check_install_traces(logger: Logger, quick: bool = False) -> list[dict]:
    """自安装记录：服务安装事件、MSI 缓存、安装器临时目录、Prefetch 残留。"""
    out: list[dict] = []

    # 1) 7045 服务安装事件（判定"什么时候装了什么服务"）
    if not quick:
        data = ps_json(
            "Get-WinEvent -FilterHashtable @{LogName='System';Id=7045} -MaxEvents 200 "
            "-ErrorAction SilentlyContinue | Select-Object TimeCreated,Message | "
            "ConvertTo-Json -Depth 2 -Compress", timeout=90)
        if isinstance(data, dict):
            data = [data]
        events = []
        for e in (data or []):
            msg = str(e.get("Message") or "")
            svc = ""
            m = re.search(r"Service Name:\s*(.+)", msg)
            if m:
                svc = m.group(1).strip()
            img = ""
            m2 = re.search(r"Service File Name:\s*(.+)", msg)
            if m2:
                img = m2.group(1).strip()
            if svc:
                events.append({"time": str(e.get("TimeCreated") or ""), "service": svc, "image": img})
        live = _live_service_names()
        ghosts = [e for e in events if e["service"].lower() not in live]
        if ghosts:
            lines = [f"{g['time'][:19]}  {g['service']}  ->  {g['image'][:120]}" for g in ghosts[:10]]
            out.append(dict(
                id="guard-install-events", severity="info", category=CAT_INSTALL,
                title=_B(f"系统记录到 {len(events)} 次服务安装，其中 {len(ghosts)} 个服务现已不存在", f"{len(events)} service install(s) recorded; {len(ghosts)} no longer exist"),
                detail="取自 Windows 系统日志（事件 7045）。这是「某软件曾安装过系统服务」的直接证据；"
                       "服务已不在 SCM 中说明已被卸载，此处仅作痕迹留存，供你核对是否符合预期。",
                evidence="\n".join(lines), fixable=False,
            ))

    # 2) MSI 安装缓存孤儿项
    out.extend(_check_msi_cache(logger))

    # 3) 安装器临时目录
    out.extend(_check_installer_temp(logger))

    # 4) Prefetch 指向已不存在的程序
    out.extend(_check_prefetch(logger))
    return out


def _live_service_names() -> set[str]:
    return {n.lower() for n in reg_list_subkeys(HKLM, SERVICES)}


def _check_msi_cache(logger: Logger) -> list[dict]:
    out: list[dict] = []
    for base in (os.path.join(os.environ.get("LOCALAPPDATA", ""), r"Microsoft\Installer"),
                 os.path.join(os.environ.get("APPDATA", ""), r"Microsoft\Installer"),
                 r"C:\Users\Public\Roaming\Microsoft\Installer"):
        if not base or not os.path.isdir(base):
            continue
        for name in os.listdir(base):
            full = os.path.join(base, name)
            if not os.path.isdir(full) or not re.fullmatch(r"\{[0-9A-Fa-f\-]{36}\}", name):
                continue
            if _msi_guid_installed(name):
                continue
            # 孤儿：产品已卸载但缓存目录还在
            out.append(dict(
                id=f"guard-msi-orphan-{name[-6:]}".lower(), severity="low", category=CAT_INSTALL,
                title=_B("MSI 安装缓存孤儿项", "Orphan MSI install cache entry"),
                detail="该 {GUID} 已不对应任何已安装程序，属于卸载后未清理的安装缓存，可安全删除。",
                evidence=full,
                fixable=True, action="quarantine_path",
                params={"path": full, "reason": "孤儿 MSI 安装缓存"},
            ))
    return out


def _msi_guid_installed(guid: str) -> bool:
    for root, hive in ((r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", HKLM),
                       (r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall", HKLM),
                       (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", HKCU)):
        if guid.upper() in {s.upper() for s in reg_list_subkeys(hive, root)}:
            return True
    return False


def _check_installer_temp(logger: Logger) -> list[dict]:
    out: list[dict] = []
    now = time.time()
    pat = re.compile(
        r"^(is-[A-Za-z0-9]{5}\.tmp|ns[uf][0-9A-F]{4}\.tmp|~nsu\.tmp|wct[0-9A-F]{4}\.tmp"
        r"|evb[0-9A-F]+\.tmp|\{[0-9A-Fa-f\-]{36}\}\.\~tmp)$", re.I)
    roots = [os.environ.get("TEMP", ""),
             os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "Temp")]
    seen = set()
    hits: list[tuple[str, float]] = []
    for tmp in roots:
        if not tmp or not os.path.isdir(tmp) or tmp.lower() in seen:
            continue
        seen.add(tmp.lower())
        try:
            names = os.listdir(tmp)
        except OSError:
            continue
        for name in names:
            if not pat.match(name):
                continue
            full = os.path.join(tmp, name)
            try:
                age_h = (now - os.path.getmtime(full)) / 3600.0
            except OSError:
                continue
            if age_h >= 1:
                hits.append((full, age_h))
    if not hits:
        return out
    hits.sort(key=lambda x: x[1], reverse=True)
    lines = [f"{p}  ({h:.0f} 小时)" for p, h in hits[:20]]
    out.append(dict(
        id="guard-insttmp", severity="low", category=CAT_INSTALL,
        title=_B(f"发现 {len(hits)} 个安装器临时残留（Inno/NSIS/MSI）",
                 f"{len(hits)} leftover installer temp items"),
        detail="安装程序退出后未清理的临时目录/文件。多数是正常安装器残留，可手动删除；"
               "如不确定来源，先查看目录内容再删，不必一键隔离。",
        evidence="\n".join(lines), fixable=False,
    ))
    return out


def _check_prefetch(logger: Logger) -> list[dict]:
    """Prefetch 里指向已不存在程序的执行记录。"""
    out: list[dict] = []
    pf = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "Prefetch")
    if not os.path.isdir(pf):
        return out
    try:
        names = [n for n in os.listdir(pf) if n.upper().endswith(".PF")]
    except OSError:
        return out
    ghosts = []
    for n in names:
        m = re.match(r"^(.+?)-[0-9A-F]{8}\.pf$", n, re.I)
        if not m:
            continue
        exe = m.group(1).upper()
        if os.path.exists(os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), exe)):
            continue
        if any(os.path.exists(os.path.join(d, exe)) for d in _path_roots()):
            continue
        ghosts.append(n)
    if ghosts:
        out.append(dict(
            id="guard-prefetch-ghost", severity="info", category=CAT_INSTALL,
            title=_B(f"Prefetch 中有 {len(ghosts)} 条已卸载程序的执行记录", f"{len(ghosts)} Prefetch entries from uninstalled programs"),
            detail="Prefetch 只是「程序何时运行过」的系统缓存，不含代码，30 天后自动过期。"
                   "若想清掉痕迹可手动删除下列 .pf 文件（需要管理员权限）。",
            evidence="\n".join(ghosts[:12]), fixable=False,
        ))
    return out


def _path_roots() -> list[str]:
    roots = []
    for env in ("SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432",
                "LOCALAPPDATA", "APPDATA", "PROGRAMDATA", "USERPROFILE"):
        p = os.environ.get(env)
        if p:
            roots.append(p)
            roots.append(os.path.join(p, "System32"))
    return roots


# --------------------------------------------------------------------------- Windows 许可

def check_windows_license(logger: Logger) -> tuple[list[dict], dict]:
    """Windows 激活/许可状态。返回 (findings, 摘要)。"""
    out: list[dict] = []
    info = {"product": "", "build": "", "activation": "未知", "edition": "", "kms": ""}

    product = _norm(reg_read(HKLM, CURRENT_VERSION, "ProductName"))
    edition = _norm(reg_read(HKLM, CURRENT_VERSION, "EditionID"))
    build = _norm(reg_read(HKLM, CURRENT_VERSION, "CurrentBuild"))
    ubr = _norm(reg_read(HKLM, CURRENT_VERSION, "UBR"))
    info.update({"product": product, "edition": edition,
                 "build": f"{build}.{ubr}" if ubr else build})

    data = ps_json(
        "Get-CimInstance SoftwareLicensingProduct -ErrorAction SilentlyContinue | "
        "Where-Object { $_.PartialProductKey -and $_.Name -match 'Windows' } | "
        "Select-Object Name,LicenseStatus,PartialProductKey,GracePeriodRemaining,"
        "LicenseFamily | ConvertTo-Json -Depth 2 -Compress", timeout=60)
    if isinstance(data, dict):
        data = [data]
    rows = data or []
    licensed = [r for r in rows if int(r.get("LicenseStatus") or 0) == 1]
    if licensed:
        r = licensed[0]
        info["activation"] = "已激活"
        info["kms"] = str(r.get("PartialProductKey") or "")
        out.append(dict(
            id="guard-license-ok", severity="info", category=CAT_LICENSE,
            title=_B(f"Windows 许可状态：已激活（{r.get('Name', '')[:60]}）", f"Windows licence: activated ({r.get('Name', '')[:60]})"),
            detail="系统处于已激活状态。许可与激活信息会被记录，用于判断系统是否被替换/重装。",
            evidence=(f"产品：{product}（{edition}）\n内部版本：{info['build']}\n"
                      f"许可证：{r.get('Name', '')}\n密钥尾号：{r.get('PartialProductKey', '')}"),
            fixable=False,
        ))
    elif rows:
        r = rows[0]
        status = int(r.get("LicenseStatus") or 0)
        label = {0: "未激活", 2: "宽限期", 3: "额外宽限", 4: "非正版宽限", 5: "通知模式",
                 6: "扩展宽限"}.get(status, f"状态 {status}")
        info["activation"] = label
        out.append(dict(
            id="guard-license-warn", severity="medium", category=CAT_LICENSE,
            title=_B(f"Windows 许可状态异常：{label}", f"Windows licence state abnormal: {label}"),
            detail="未激活或非正版状态会导致部分安全更新、Defender 功能受限，"
                   "也常出现在被精简/篡改的系统镜像上。建议到「设置 → 系统 → 激活」核实。",
            evidence=(f"产品：{product}（{edition}）\n许可证：{r.get('Name', '')}\n"
                      f"状态：{label}（LicenseStatus={status}）\n"
                      f"剩余宽限：{r.get('GracePeriodRemaining', 0)} 分钟"),
            fixable=False,
        ))
    else:
        out.append(dict(
            id="guard-license-unknown", severity="info", category=CAT_LICENSE,
            title=_B("无法读取 Windows 许可状态", "Cannot read the Windows licence state"),
            detail="当前权限或系统策略限制，未能读取 SoftwareLicensingProduct。"
                   "可在管理员权限下重试，或用 slmgr /dlv 手工核对。",
            evidence=f"产品：{product}（{edition}）",
            fixable=False,
        ))
    return out, info


# --------------------------------------------------------------------------- 异常扫盘

def probe_disk_scan(logger: Logger, sample_seconds: float = 2.5,
                    min_mb_per_sec: float = 300.0, min_handles: int = 500) -> list[dict]:
    """采样各进程读盘速率，找出大量读取磁盘的进程（供人工核对，不做断言）。

    用 Win32_PerfRawData_PerfProc_Process 的 IOReadBytes 累计值做两次差值；
    部分系统只暴露每秒速率，则取两次采样的峰值。不需要管理员权限。
    """
    try:
        self_name = os.path.basename(sys.executable or "").lower()
    except Exception:
        self_name = ""
    script = ("Get-CimInstance Win32_PerfRawData_PerfProc_Process -ErrorAction SilentlyContinue | "
              "Where-Object { $_.IDProcess -ne 0 } | Select-Object IDProcess,Name,IOReadBytes,"
              "IOReadBytesPersec,HandleCount | ConvertTo-Json -Depth 2 -Compress")

    def snap():
        data = ps_json(script, timeout=60)
        if isinstance(data, dict):
            data = [data]
        rows = {}
        for r in (data or []):
            try:
                rows[int(r.get("IDProcess") or 0)] = {
                    "name": str(r.get("Name") or ""),
                    "io": int(r.get("IOReadBytes") or 0),
                    "rate": float(r.get("IOReadBytesPersec") or 0),
                    "handles": int(r.get("HandleCount") or 0),
                }
            except Exception:
                continue
        return rows

    first = snap()
    if not first:
        return []
    t0 = time.time()
    time.sleep(max(1.0, sample_seconds))
    second = snap()
    dt = max(0.5, time.time() - t0)
    if not second:
        return []

    hits: list[dict] = []
    for pid, cur in second.items():
        prev = first.get(pid) or {}
        if cur["io"] and prev.get("io"):
            # 累计值可用于精确求平均速率
            mbs = max(0, cur["io"] - prev["io"]) / dt / (1024 * 1024)
        else:
            # 部分系统只暴露每秒速率，直接取两次采样的峰值
            mbs = max(cur.get("rate") or 0, prev.get("rate") or 0) / (1024 * 1024)
        if mbs < 0.1:
            continue
        if mbs < min_mb_per_sec and cur["handles"] < min_handles:
            continue
        name = re.sub(r"#\d+$", "", cur["name"]).lower()
        if name in ("_total", "idle", "memory compression"):
            continue
        if self_name and name == self_name:
            continue
        proc = _proc_info(pid)
        pname = (proc.get("Name") or name)
        if self_name and pname.lower() == self_name:
            continue
        hits.append({
            "pid": pid,
            "name": pname,
            "path": proc.get("ExecutablePath") or "",
            "cmd": proc.get("CommandLine") or "",
            "mb_per_sec": round(mbs, 1),
            "handles": cur["handles"],
            "whitelisted": name in HEAVY_READER_WHITELIST or pname.lower() in HEAVY_READER_WHITELIST,
        })
    hits.sort(key=lambda x: x["mb_per_sec"], reverse=True)
    return hits[:20]


def _proc_info(pid: int) -> dict:
    data = ps_json(f"Get-CimInstance Win32_Process -Filter \"ProcessId={int(pid)}\" | "
                   "Select-Object ProcessId,Name,ExecutablePath,CommandLine | "
                   "ConvertTo-Json -Compress", timeout=30)
    if isinstance(data, list):
        data = data[0] if data else {}
    return data or {}


def match_vault_keys(procs: list[dict], vault) -> list[dict]:
    """在疑似扫盘进程里查找是否触及保险库密钥（命令行 / 路径 / 目录）。

    只报告可以确证的命中；无法确证的标为"疑似"。
    """
    if not vault or not procs:
        return []
    try:
        entries = vault.entries() or []
    except Exception:
        return []
    if not entries:
        return []

    results: list[dict] = []
    for p in procs:
        blob = " ".join([str(p.get("cmd") or ""), str(p.get("path") or "")])
        hit_entries = []
        for e in entries:
            val = str(e.get("value") or "")
            if not val or len(val) < 6:
                continue
            if val in blob:
                hit_entries.append(e)
        under_vault = False
        try:
            from .vault import vault_dir
            vd = vault_dir().lower()
            under_vault = vd and vd in str(p.get("path") or "").lower()
        except Exception:
            under_vault = False
        if hit_entries or under_vault:
            results.append({"proc": p, "entries": hit_entries, "under_vault": under_vault,
                            "level": "确认"})
        elif not p.get("whitelisted"):
            results.append({"proc": p, "entries": [], "under_vault": False, "level": "疑似"})
    return results


# --------------------------------------------------------------------------- 汇总

def build_env_checks(baseline: dict, registry_problems: int, install_notes: int,
                     license_info: dict, scan_findings: list[dict], vault_hits: list[dict]) -> list:
    """把防护检查的结果转成「环境自检」页的条目（名称与说明按当前语言生成）。"""
    from .i18n import is_en
    from .scanner import EnvCheck

    def _t(zh: str, en: str) -> str:
        return en if is_en() else zh

    checks: list[EnvCheck] = []

    checks.append(EnvCheck(
        "guard-baseline", _t("系统环境基线", "System baseline"),
        "ok" if registry_problems == 0 else "warn",
        _t(f"已核对 {baseline.get('items', 0)} 项基线：Shell / Userinit / AppInit / IFEO / BootExecute "
           f"/ 服务落点，未见偏离。",
           f"Checked {baseline.get('items', 0)} baseline items: Shell / Userinit / AppInit / IFEO / "
           "BootExecute / service paths — no deviation.")
        if registry_problems == 0 else
        _t(f"发现 {registry_problems} 处基线偏离（见问题列表「防护」类），可按风险从低到高修复。",
           f"{registry_problems} baseline deviation(s) found (see the Protection category); "
           "fixable from low risk upward."),
        "" if registry_problems == 0 else _t("修复基线", "Fix baseline"),
        "" if registry_problems == 0 else "guard_fix",
    ))

    checks.append(EnvCheck(
        "guard-install", _t("自安装记录", "Install traces"),
        "ok" if install_notes == 0 else "warn",
        _t("未发现异常安装痕迹。", "No abnormal install traces found.") if install_notes == 0 else
        _t(f"发现 {install_notes} 类安装痕迹（服务安装事件 / MSI 孤儿缓存 / 安装器临时目录 / Prefetch）。"
           "属痕迹留存，可逐项确认后清理。",
           f"{install_notes} kind(s) of install traces found (service install events / orphaned MSI cache / "
           "installer temp folders / Prefetch). These are traces only; review and clean as needed."),
        "" if install_notes == 0 else _t("清理痕迹", "Clean traces"),
        "" if install_notes == 0 else "guard_fix",
    ))

    act = license_info.get("activation") or "未知"
    act_en = {"已激活": "Activated", "未激活": "Not activated", "宽限期": "Grace period",
              "通知模式": "Notification mode", "未知": "Unknown"}.get(act, act)
    checks.append(EnvCheck(
        "guard-license", _t("Windows 许可状态", "Windows licence"),
        "ok" if act == "已激活" else "warn",
        _t(f"{license_info.get('product') or 'Windows'}（{license_info.get('edition') or '-'}）"
           f" 版本 {license_info.get('build') or '-'}，激活状态：{act}",
           f"{license_info.get('product') or 'Windows'} ({license_info.get('edition') or '-'}) "
           f"build {license_info.get('build') or '-'}, activation: {act_en}"),
        "", "",
    ))

    top = [s for s in scan_findings if not s.get("whitelisted")][:3]
    if not scan_findings:
        checks.append(EnvCheck("guard-disk", _t("异常扫盘行为", "Disk-scan behaviour"), "ok",
                               _t("本次采样未发现异常的大量读盘进程。",
                                  "No abnormal heavy-disk-read processes in this sample."), "", ""))
    else:
        if is_en():
            names = ", ".join(f"{s['name']}(PID {s['pid']}, {s['mb_per_sec']} MB/s)" for s in top)
        else:
            names = "、".join(f"{s['name']}(PID {s['pid']}, {s['mb_per_sec']} MB/s)" for s in top)
        checks.append(EnvCheck(
            "guard-disk", _t("异常扫盘行为", "Disk-scan behaviour"), "warn",
            _t(f"采样到 {len(scan_findings)} 个高读盘进程：{names}。"
               "已安装的杀毒/索引/同步工具属正常；不认识的进程在扫盘需要人工核对来源。",
               f"Sampled {len(scan_findings)} heavy-disk-read process(es): {names}. "
               "Antivirus / indexing / sync tools are normal; unknown scanners need manual review."),
            _t("查看详情", "View details"), "guard_view",
        ))

    if not vault_hits:
        checks.append(EnvCheck("guard-vaultkey", _t("密钥/财税凭证暴露面", "Key / tax-credential exposure"),
                               "ok",
                               _t("未发现扫盘进程触及保险库中的密钥或财税凭证。",
                                  "No disk-scanning process touched vault keys or tax credentials."), "", ""))
    else:
        confirmed = [h for h in vault_hits if h["level"] == "确认"]
        checks.append(EnvCheck(
            "guard-vaultkey", _t("密钥/财税凭证暴露面", "Key / tax-credential exposure"),
            "fail" if confirmed else "warn",
            _t(f"发现 {len(confirmed)} 个进程已触及保险库密钥（确认），"
               f"另有 {len(vault_hits) - len(confirmed)} 个疑似扫盘进程。详见「密钥保险库」页。",
               f"{len(confirmed)} process(es) confirmed to touch vault keys, "
               f"plus {len(vault_hits) - len(confirmed)} suspected scanning process(es). "
               "See the Key vault tab.")
            if confirmed else
            _t(f"发现 {len(vault_hits) - len(confirmed)} 个疑似扫盘进程，未发现密钥原文命中；"
               "仍建议核对进程来源。",
               f"{len(vault_hits) - len(confirmed)} suspected scanning process(es); no key plaintext match "
               "found. Still consider reviewing their origin."),
            _t("查看命中", "View matches"), "vault_view",
        ))
    return checks


def run_guard(logger: Logger, snap, vault=None, quick: bool = False) -> tuple[list[dict], list, dict]:
    """执行全部防护检查，返回 (findings, env_checks, 摘要)。"""
    logger.info("开始防护检查（环境基线 / 注册表 / 自安装记录 / Windows 许可 / 扫盘）")

    baseline = {"items": 5}
    registry = check_registry(logger, snap)
    install = check_install_traces(logger, quick=quick)
    license_findings, license_info = check_windows_license(logger)
    scan_procs = [] if quick else probe_disk_scan(logger)
    vault_hits = match_vault_keys(scan_procs, vault) if scan_procs else []

    findings: list[dict] = []
    findings.extend(registry)
    findings.extend(install)
    findings.extend(license_findings)

    # 异常扫盘 + 密钥命中
    normal_scan = [s for s in scan_procs if not s.get("whitelisted")]
    if normal_scan:
        lines = [f"PID {s['pid']:>6}  {s['name'][:28]:<28} {s['mb_per_sec']:>8} MB/s  "
                 f"句柄 {s['handles']:>5}  {s['path'][:80]}" for s in normal_scan[:8]]
        findings.append(dict(
            id="guard-disk-scan", severity="info", category=CAT_GUARD,
            title=_B(f"有 {len(normal_scan)} 个进程在持续大量读取磁盘（供核对）", f"{len(normal_scan)} process(es) are reading the disk heavily (for review)"),
            detail="这些进程在采样窗口内读盘量明显偏高。读盘本身不等于恶意——备份、同步、索引、"
                   "杀毒扫描都会大量读盘；但如果有你完全不认识的进程在扫盘，就值得查它的来源。"
                   "本项为 2.5 秒采样窗口内的瞬时峰值，不代表持续占用；"
                   "无法确认它读了哪些文件，因此只做提示，不判为高危。",
            evidence="\n".join(lines), fixable=False,
        ))

    confirmed = [h for h in vault_hits if h["level"] == "确认"]
    if confirmed:
        detail_lines = []
        for h in confirmed[:8]:
            p = h["proc"]
            marks = "、".join(f"{e.get('label') or e.get('kind')}（{e.get('value','')}）"
                             for e in h["entries"][:4])
            detail_lines.append(f"PID {p['pid']} {p['name']} {p['path'][:90]}\n"
                                f"    命中：{marks or '路径位于保险库目录'}")
        findings.append(dict(
            id="guard-vault-hit", severity="critical", category=CAT_KEYS,
            title=_B(f"有 {len(confirmed)} 个进程触及了保险库中的密钥/财税凭证", f"{len(confirmed)} process(es) touched vault keys / tax credentials"),
            detail="这是可以确证的命中（密钥原文出现在进程命令行，或进程自身位于保险库目录）。"
                   "请立即核对该进程来源，必要时在「一键修复」中终止并隔离。",
            evidence="\n".join(detail_lines), fixable=False,
        ))

    env_checks = build_env_checks(baseline, len([f for f in registry if f["severity"] != "info"]),
                                  len(install), license_info, normal_scan, vault_hits)
    summary = {
        "registry": len(registry),
        "install": len(install),
        "license": license_info,
        "disk_scan": len(normal_scan),
        "vault_hits": len(vault_hits),
        "checked_at": now_iso(),
    }
    logger.ok(f"防护检查完成：注册表 {len(registry)} 项、自安装 {len(install)} 项、"
              f"扫盘进程 {len(normal_scan)} 个、密钥命中 {len(confirmed)} 个")
    return findings, env_checks, summary
