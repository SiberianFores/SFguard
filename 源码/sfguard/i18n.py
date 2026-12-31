"""中英双语支持：界面文案、分类/等级、报告标题。

默认中文；语言设置保存在数据目录 settings.json，切换后立即生效并持久化。
"""

from __future__ import annotations

import json
import os
import threading

from .util import data_root

SUPPORTED = ("zh", "en")
DEFAULT = "zh"

_lock = threading.Lock()
_lang: str | None = None

# key: (中文, English)
_STRINGS = {
    # 头部
    "app_subtitle": ("系统安全体检", "Security Checkup"),
    "badge_admin": ("● 管理员权限", "● Administrator"),
    "badge_user": ("● 普通权限（只读体检）", "● Standard user (read-only scan)"),
    "badge_elevated": ("已提权", "Elevated"),
    "btn_elevate": ("以管理员身份运行", "Run as administrator"),
    "btn_lang": ("中 / EN", "中 / EN"),

    # 联络与反馈弹窗
    "support_copied": ("已复制", "Copied"),
    "support_hint": ("点击邮箱可复制地址。反馈时请附上版本号与问题描述。",
                     "Click the email to copy it. Please include the app version and a short description."),

    # 密钥保险库 · 财税凭证（v1.3.4 补齐英文）
    "vault_protected": ("🔒 重点保护", "🔒 Protected"),
    "vault_tax_note": (
        "　财税凭证 {tax} 条已纳入重点保护（敏感条目共 {total} 条，全部 DPAPI 加密）",
        "  {tax} tax credential(s) protected (sensitive total {total}, all DPAPI-encrypted)"),
    "vault_scan_none": ("上次体检：未发现异常扫盘", "Last scan: no abnormal disk scanning"),
    "vault_scan_hit": ("⚠ 上次体检：{title}", "⚠ Last scan: {title}"),
    "vault_scan_info": ("上次体检：{title}", "Last scan: {title}"),
    "vault_pick_title": ("选择密钥类型", "Choose key type"),
    "vault_pick_prompt": ("这条记录属于哪一类？", "What kind of record is this?"),
    "vault_pick_hint": (
        "财税凭证会被重点保护：明文泄露告警升级、异常扫盘时单独比对。",
        "Tax credentials get extra protection: leak alerts are escalated and "
        "disk-scan hits are matched separately."),
    "vault_pick_auto": ("自动识别（钱包地址 / 私钥 / 助记词 / 税号）",
                        "Auto-detect (wallet / private key / seed / tax ID)"),
    "vault_pick_taxid": ("财税凭证 · 税号 / 统一社会信用代码",
                         "Tax credential · Tax ID / USCC"),
    "vault_pick_taxcert": ("财税凭证 · 账号 / 密码", "Tax credential · account / password"),
    "vault_pick_text": ("其他自定义文本", "Other custom text"),
    "vault_cancel": ("取消", "Cancel"),
    "vault_add_prompt_tax": ("粘贴财税凭证（税号 / 统一社会信用代码 / 财税账号密码）：",
                             "Paste the tax credential (Tax ID / USCC / account & password):"),
    "vault_add_prompt_key": ("粘贴钱包地址 / 私钥 / 助记词：",
                             "Paste the wallet address / private key / seed phrase:"),
    "vault_add_local": ("（仅保存在本机加密保险库，不会上传）",
                        "(stored only in the local encrypted vault, never uploaded)"),
    "vault_name_title": ("命名", "Name"),
    "vault_name_prompt": ("给这个密钥起个名字（可留空）：",
                          "Give this key a name (optional):"),
    "vault_tax_added": (
        "\n\n该条目已纳入财税凭证重点保护：\n"
        "• 明文泄露检查时告警等级提升为高危\n"
        "• 出现异常扫盘行为时会单独比对并列出命中\n"
        "• 在列表中标记为 🔒 重点保护",
        "\n\nThis entry is now protected as a tax credential:\n"
        "• Leak alerts are escalated to high severity\n"
        "• Disk-scan behaviour is matched against it separately\n"
        "• Shown as 🔒 Protected in the list"),

    # 密钥类型显示名
    "kind_seed": ("助记词", "Seed phrase"),
    "kind_hex64": ("私钥 / 哈希", "Private key / hash"),
    "kind_base58": ("Base58 密钥", "Base58 key"),
    "kind_eth_address": ("EVM 地址", "EVM address"),
    "kind_btc_address": ("BTC 地址", "BTC address"),
    "kind_qtc_address": ("QTC 地址", "QTC address"),
    "kind_tax_id": ("财税税号", "Tax ID"),
    "kind_tax_cert": ("财税账号/密码", "Tax account/password"),
    "kind_text": ("自定义文本", "Custom text"),
    "kind_unknown": ("未分类", "Unclassified"),

    # 评分
    "score_title": ("安全评分", "Security score"),
    "score_none": ("尚未检查", "Not scanned yet"),
    "score_pending": ("待检查", "Pending"),
    "score_of": ("/ 100", "/ 100"),

    # 主按钮
    "btn_scan": ("🔍  开始安全检查", "🔍  Start scan"),
    "btn_fix_all": ("🛠  一键修复全部问题", "🛠  Fix all issues"),
    "btn_export": ("📄  导出检查报告", "📄  Export report"),
    "btn_quarantine": ("隔离区", "Quarantine"),
    "btn_rundir": ("运行目录", "Data folder"),

    # 环境
    "env_title": ("运行环境", "Environment"),
    "btn_fill": ("补齐", "Fix"),
    "env_admin": ("管理员权限", "Administrator"),
    "env_defender_svc": ("Defender 服务", "Defender service"),
    "env_defender_policy": ("Defender 策略", "Defender policy"),
    "env_exposure": ("外网暴露", "Internet exposure"),
    "env_vault": ("密钥保险库", "Key vault"),
    "status_pending": ("待检测", "Pending"),

    # 标签页
    "tab_overview": ("总览", "Overview"),
    "tab_issues": ("问题列表", "Findings"),
    "tab_env": ("环境自检", "Environment"),
    "tab_log": ("运行日志", "Log"),
    "tab_ioc": ("IoC 数据库", "IoC database"),
    "tab_vault": ("密钥保险库", "Key vault"),

    # 表格
    "col_sev": ("等级", "Severity"),
    "col_cat": ("类别", "Category"),
    "col_title": ("问题", "Issue"),
    "col_status": ("状态", "Status"),
    "col_name": ("检查项", "Check"),
    "col_state": ("状态", "State"),
    "col_detail": ("说明", "Details"),
    "detail_title": ("详情与证据", "Details & evidence"),
    "btn_fix_item": ("修复此项", "Fix this"),

    # 保险库
    "vault_status": ("保险库：{n} 个条目 · {state} · 仅本机 · {path}",
                     "Vault: {n} entries · {state} · local only · {path}"),
    "vault_state_on": ("已加密", "encrypted"),
    "vault_state_off": ("未创建", "not created"),
    "btn_vault_add": ("＋ 添加密钥", "＋ Add key"),
    "btn_vault_check": ("检查泄露", "Check leaks"),
    "btn_vault_remove": ("删除选中", "Remove selected"),
    "btn_vault_open": ("打开目录", "Open folder"),
    "vault_note": (
        "保险库仅保存在本机 %LOCALAPPDATA%\\SFguardVault，使用 Windows DPAPI 按当前用户加密；"
        "不联网、不上传，打包程序目录不会带走它。查杀时会自动排除库中的密钥。",
        "The vault lives only in %LOCALAPPDATA%\\SFguardVault and is encrypted with Windows DPAPI "
        "for the current user. It never goes online, is never uploaded, and is not included when "
        "the program folder is packaged. Keys in the vault are excluded from malware removal."),
    "col_label": ("名称", "Label"),
    "col_kind": ("类型", "Type"),
    "col_value": ("值（掩码）", "Value (masked)"),
    "col_added": ("加入时间", "Added"),

    # 状态栏 / 运行
    "ready": ("就绪", "Ready"),
    "scan_running": ("正在体检……", "Scanning…"),
    "scan_done": ("体检完成：{score} 分（{level}）", "Scan complete: {score}/100 ({level})"),
    "fix_running": ("正在修复……", "Fixing…"),
    "fix_done": ("修复完成：成功 {ok}，失败 {failed}，正在复检……",
                 "Fix complete: {ok} succeeded, {failed} failed. Rescanning…"),
    "env_fixing": ("正在补齐运行环境……", "Repairing environment…"),

    # 等级 / 状态
    "level_safe": ("安全", "Safe"),
    "level_notice": ("注意", "Attention"),
    "level_danger": ("危险", "Danger"),
    "level_severe": ("严重", "Critical"),
    "status_handled": ("已处理", "Resolved"),
    "support_author": ("作者", "Author"),
    "support_title_short": ("联络与反馈", "Contact & feedback"),
    "support_title": ("联络与反馈 · SFguard", "Contact & feedback · SFguard"),
    "status_todo": ("待处理", "Pending"),
    "status_excluded": ("已排除", "Excluded"),
    "exclude_btn": ("排除此项", "Exclude"),
    "unexclude_btn": ("取消排除", "Unexclude"),

    # 总览
    "ov_welcome": (
        "\n  SFguard 正在准备体检……\n\n"
        "  本工具针对「假 DDU 安装包 → 隐藏挖矿木马」及新出现的 Quantus 寄生挖矿：\n"
        "  会检测挖矿端口、外网暴露、密钥窃取痕迹，并提供本地加密的密钥保险库。\n\n"
        "  检查项：进程 · 文件哈希 · 计划任务 · 注册表启动项 · 服务 · WMI ·\n"
        "           Defender 状态与排除项 · hosts · 代理 · 防火墙 · 网络端口 · 密钥\n",
        "\n  SFguard is getting ready…\n\n"
        "  This tool targets the fake-DDU mining trojan and the newer Quantus parasitic\n"
        "  miner: mining ports, internet exposure, key-theft traces, plus a local\n"
        "  encrypted key vault.\n\n"
        "  Checks: processes · file hashes · scheduled tasks · Run keys · services · WMI ·\n"
        "          Defender status/exclusions · hosts · proxy · firewall · ports · keys\n"),
    "ov_done": ("\n  体检完成：{score} 分（{level}）\n", "\n  Scan complete: {score}/100 ({level})\n"),
    "ov_counts": ("  严重 {c}   高危 {h}   中危 {m}   低危 {l}   提示 {i}\n",
                  "  Critical {c}   High {h}   Medium {m}   Low {l}   Info {i}\n"),
    "ov_clean": ("  ✅ 未发现木马残留与系统异常。\n", "  ✅ No malware leftovers or system anomalies found.\n"),
    "ov_clean_tip": ("  建议保持 Defender 实时保护开启并定期更新病毒库。\n",
                     "  Keep Defender real-time protection on and update signatures regularly.\n"),
    "ov_priority": ("  需要优先处理：\n", "  Priority items:\n"),
    "ov_only_low": ("   • 仅有中低风险项，可在「问题列表」中查看。\n",
                    "   • Only low/medium risk items; see the Findings tab.\n"),
    "ov_fix_hint": ("\n  提示：点击左侧「一键修复全部问题」可自动处置；\n"
                    "        修复完成后会自动复检并更新评分。\n",
                    "\n  Tip: use “Fix all issues” on the left; the app rescans automatically\n"
                    "       and refreshes the score when done.\n"),
    "ov_stats": ("  扫描：进程 {p} · 任务 {t} · 服务 {s} · 文件 {f}（哈希 {h}）· {sec} 秒\n",
                 "  Scan: {p} processes · {t} tasks · {s} services · {f} files ({h} hashed) · {sec}s\n"),
    "ov_time": ("  时间：{time}\n", "  Time: {time}\n"),
}

_CATEGORY = {
    "进程": "Process",
    "文件": "File",
    "持久化": "Persistence",
    "防御": "Defense",
    "网络": "Network",
    "残留": "Residue",
    "环境": "Environment",
    "密钥": "Key",
    "防护": "Protection",
    "自安装": "Install traces",
    "许可": "Licence",
    "外设": "Peripherals",
}

_SEVERITY = {
    "critical": ("严重", "Critical"),
    "high": ("高危", "High"),
    "medium": ("中危", "Medium"),
    "low": ("低危", "Low"),
    "info": ("提示", "Info"),
}

# 生成式文案的常见句式（英文渲染用）
_TEXT_RULES = [
    (r"发现 Armorsteal 后门/挖矿进程 \(PID (\d+)\)", r"Armorsteal backdoor/miner process (PID \1)"),
    (r"发现 Armorsteal 计划任务「(.+?)」", r"Armorsteal scheduled task “\1”"),
    (r"发现 Armorsteal 后门/挖矿目录 (.+)", r"Armorsteal backdoor/miner folder \1"),
    (r"发现假 OpenSpeedy / Armorsteal 落地目录 (.+)", r"Fake OpenSpeedy / Armorsteal folder \1"),
    (r"发现可疑 SystemHealth 目录 (.+)", r"Suspicious SystemHealth folder \1"),
    (r"发现 Armorsteal 安装痕迹日志 (.+)", r"Armorsteal loader log \1"),
    (r"发现疑似 Armorsteal 文件：(.+)", r"Suspected Armorsteal file: \1"),
    (r"下载目录存在假 OpenSpeedy 投递包：(.+)", r"Fake OpenSpeedy (Armorsteal) package in Downloads: \1"),
    (r"DNS 缓存中存在 Armorsteal C2 域名（(\d+) 个）", r"Armorsteal C2 domains in DNS cache (\1)"),
    (r"发现 Armorsteal 进程的网络连接（PID (\d+)）", r"Armorsteal process network connection (PID \1)"),
    (r"发现从假 OpenSpeedy 网站下载过文件（(.+?)）", r"Downloaded files from fake OpenSpeedy site (\1)"),
    (r"发现已知恶意进程 (.+?) \(PID (\d+)\)", r"Known malicious process \1 (PID \2)"),
    (r"进程命令行含挖矿特征 \(PID (\d+)\)", r"Mining command line detected (PID \1)"),
    (r"进程从系统伪装目录运行 \(PID (\d+)\)", r"Process running from a masquerading folder (PID \1)"),
    (r"系统组件名出现在非系统目录 \(PID (\d+)\)", r"System component name outside System32 (PID \1)"),
    (r"发现挖矿程序进程 (.+?)（(\d+) 个实例）", r"Mining process found: \1 (\2 instances)"),
    (r"发现恶意计划任务「(.+?)」", r"Malicious scheduled task “\1”"),
    (r"计划任务包含木马特征「(.+?)」", r"Scheduled task with malware indicators “\1”"),
    (r"高频自启任务从可疑目录运行「(.+?)」", r"High-frequency autostart from a suspicious folder “\1”"),
    (r"可疑开机启动项 (.+?)（(.+?)）", r"Suspicious startup entry \1 (\2)"),
    (r"启动目录快捷方式指向可疑目录", "Startup shortcut points to a suspicious folder"),
    (r"可疑系统服务 (.+)", r"Suspicious service \1"),
    (r"发现可疑 WMI 永久事件订阅 (.+)", r"Suspicious WMI permanent subscription \1"),
    (r"映像劫持：(.+?) 的调试器被替换", r"Image hijack: debugger replaced for \1"),
    (r"Winlogon (.+?) 被篡改", r"Winlogon \1 tampered"),
    (r"AppInit_DLLs 已启用并注入 DLL", "AppInit_DLLs enabled with injected DLLs"),
    (r"无法读取 Defender 状态", "Cannot read Defender status"),
    (r"Microsoft Defender 反病毒服务未运行", "Microsoft Defender antivirus service is not running"),
    (r"Defender 实时保护已关闭", "Defender real-time protection is off"),
    (r"Defender 病毒库已 (\d+) 天未更新", r"Defender signatures are \1 days old"),
    (r"Defender 存在高危排除项", "High-risk Defender exclusions found"),
    (r"Defender 策略注册表被写入排除项", "Defender policy exclusions injected"),
    (r"Defender 被策略强制关闭", "Defender disabled by policy"),
    (r"UAC 提权提示已被关闭", "UAC elevation prompts disabled"),
    (r"UAC 安全桌面被关闭", "UAC secure desktop disabled"),
    (r"hosts 文件存在可疑条目", "Suspicious hosts entries"),
    (r"系统代理指向已失效的本地端口", "System proxy points to a dead local port"),
    (r"防火墙规则引用了可疑目录程序", "Firewall rule references a suspicious program"),
    (r"本机监听木马专用端口 (\d+)", r"Local trojan port \1 is listening"),
    (r"可疑进程外连矿池端口 (\d+)", r"Suspicious process connects to mining port \1"),
    (r"本机在挖矿端口 (\d+) 上监听（(.+?)）", r"Listening on mining port \1 (\2)"),
    (r"连接到挖矿端口 (\d+)（(.+?)）", r"Connected to mining port \1 (\2)"),
    (r"DNS 缓存中存在矿池/Quantus 域名（(\d+) 个）", r"Mining/Quantus domains in DNS cache (\1)"),
    (r"历史连接记录：曾连接挖矿端口 (\d+)（(.+?)）", r"History: previously connected to mining port \1 (\2)"),
    (r"环境存在外网暴露风险（(.+?)）", r"Internet exposure risk (\1)"),
    (r"发现木马载荷目录 (.+)", r"Malware payload folder \1"),
    (r"ProgramData 下发现随机命名目录 (.+)", r"Randomly named folder under ProgramData: \1"),
    (r"Caches 下发现八位随机子目录 (.+)", r"8-hex random folder under Caches: \1"),
    (r"发现木马配置特征文件（.src/.o/.p/wsc）", "Malware config artifacts (.src/.o/.p/wsc)"),
    (r"文件哈希命中已知恶意样本：(.+)", r"Known malicious sample hash: \1"),
    (r"可疑文件（不在已知哈希库）：(.+)", r"Suspicious file (not in hash DB): \1"),
    (r"发现假 DDU 投毒包内的安装器", "Installer from a fake-DDU package"),
    (r"下载目录存在假 DDU 安装包：(.+)", r"Fake DDU package in Downloads: \1"),
    (r"发现 WinRing0x64.sys 内核漏洞驱动", "WinRing0x64.sys vulnerable driver found"),
    (r"Defender 历史检测记录：(.+)", r"Defender detection history: \1"),
    (r"保险库无法解密", "Vault cannot be decrypted"),
    (r"未启用虚拟保险库", "Key vault is not enabled"),
    (r"程序目录中发现保险库副本，打包会一起带走", "Vault copy inside the program folder (would be packaged)"),
    (r"保险库密钥出现在明文文件中（(\d+) 处）", r"Vault key found in plaintext files (\1)"),
    (r"密钥出现在 (\d+) 个进程的命令行中", r"Key appears in \1 process command lines"),
    (r"含保险库密钥，已排除查杀：(.+)", r"Excluded from scan (contains a vault key): \1"),
    (r"虚拟保险库已启用：(\d+) 个条目（DPAPI 加密，仅本机）",
     r"Key vault enabled: \1 entries (DPAPI, local only)"),
    (r"该进程名属于本次「假 DDU」木马家族（本地代理或改名矿工内核）。",
     "This process name belongs to the fake-DDU family (local proxy or renamed miner)."),
    (r"命中特征：(.+)", r"Matched indicator: \1"),
    (r"U 盘根目录发现 autorun\.inf（(.+?)）", r"autorun.inf found on removable drive \1"),
    (r"U 盘存在可被重装利用的目录：(.+)", r"Reinstall-abuse folder on USB drive: \1"),
    (r"U 盘存在离线安装注入文件：(.+)", r"Offline-install injection file on USB drive: \1"),
    (r"U 盘出现木马专有文件名：(.+)", r"Malware-specific filename on USB drive: \1"),
    (r"U 盘存在隐藏的可执行文件/脚本：(.+)", r"Hidden executable/script on USB drive: \1"),
    (r"U 盘存在双扩展名文件：(.+)", r"Double-extension file on USB drive: \1"),
    (r"U 盘根目录存在可执行文件/脚本：(.+)", r"Executable/script in USB drive root: \1"),
    (r"U 盘存在驱动文件：(.+)", r"Driver file on USB drive: \1"),
    (r"U 盘文件哈希命中已知恶意样本：(.+)", r"USB file matches known malicious sample: \1"),
    (r"发现同时具备键盘与存储接口的复合 USB 设备", "Composite USB device with both keyboard and storage interfaces"),
    (r"检测到 (\d+) 个 USB 设备.*", r"\1 USB device(s) detected"),
    (r"检测到 (\d+) 个可移动/USB 存储卷", r"\1 removable/USB volume(s) detected"),
    (r"任务动作/参数命中 IoC：(.+)", r"Task action/arguments match IoC: \1"),
    (r"当前外泄的是钱包\*\*地址\*\*，属于公开信息，被看到不会直接损失资产；"
     r"但私钥/助记词一旦明文保存务必尽快清理。",
     "The leaked value is a wallet address (public); exposing it does not directly "
     "lose funds, but private keys or seed phrases in plaintext must be cleaned up."),
]


# --------------------------------------------------------------------------- 语言状态

def settings_path() -> str:
    return os.path.join(data_root(), "settings.json")


def load_lang() -> str:
    global _lang
    with _lock:
        if _lang:
            return _lang
        try:
            with open(settings_path(), "r", encoding="utf-8") as f:
                data = json.load(f)
            code = str(data.get("lang") or DEFAULT).lower()
        except Exception:
            code = DEFAULT
        _lang = code if code in SUPPORTED else DEFAULT
        return _lang


def set_lang(code: str, persist: bool = False) -> str:
    global _lang
    code = (code or DEFAULT).lower()
    if code not in SUPPORTED:
        code = DEFAULT
    with _lock:
        _lang = code
    if persist:
        try:
            os.makedirs(os.path.dirname(settings_path()), exist_ok=True)
            data = {}
            try:
                with open(settings_path(), "r", encoding="utf-8") as f:
                    data = json.load(f) or {}
            except Exception:
                data = {}
            data["lang"] = code
            with open(settings_path(), "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
        except Exception:
            pass
    return code


def lang() -> str:
    return load_lang()


def is_en() -> bool:
    return lang() == "en"


def t(key: str, **kwargs) -> str:
    zh_en = _STRINGS.get(key)
    if not zh_en:
        return key
    text = zh_en[1] if is_en() else zh_en[0]
    if kwargs:
        try:
            text = text.format(**kwargs)
        except Exception:
            pass
    return text


def category(name: str) -> str:
    if not is_en():
        return name
    return _CATEGORY.get(name, name)


def severity(code: str) -> str:
    zh, en = _SEVERITY.get(code, (code, code))
    return en if is_en() else zh


def level_label(score: int) -> str:
    if score >= 95:
        key = "level_safe"
    elif score >= 80:
        key = "level_notice"
    elif score >= 55:
        key = "level_danger"
    else:
        key = "level_severe"
    return t(key)


def status_label(status: str) -> str:
    if status in ("已处理", "Resolved"):
        return t("status_handled")
    return t("status_todo")



# v1.3.5 / v1.3.6 新增检测项（英文界面同步）
_TEXT_RULES += [
    (r"发现 ScreenConnect 远程控制后门服务「(.+?)」", r"ScreenConnect backdoor service found: \1"),
    (r"发现 ScreenConnect 远程控制后门：(.+)", r"ScreenConnect backdoor found: \1"),
    (r"发现伪装成 VC\+\+ 运行库的远程控制目录[：:]?\s*(.+)", r"ScreenConnect client disguised as a VC++ runtime folder: \1"),
    (r"发现 ScreenConnect 后门外连", "ScreenConnect backdoor outbound connection"),
    (r"已卸载远控工具 AnyDesk 的服务残留「(.+?)」", r"AnyDesk service left behind after uninstall: \1"),
    (r"防火墙放行规则指向可疑/已删除程序「(.+?)」", r"Firewall allow rule points to a suspicious/deleted program: \1"),
    (r"本机在远控端口 (\d+) 上监听", r"Listening on remote-control port \1"),
    (r"发现 netsh 端口转发规则", "netsh port-proxy rule found"),
    (r"隐藏计划任务含木马特征「(.+?)」", r"Hidden scheduled task with malware indicators: \1"),
    (r"发现 (\d+) 个安装器临时残留（Inno/NSIS/MSI）", r"\1 leftover installer temp items (Inno/NSIS/MSI)"),
    (r"有 (\d+) 个进程在持续大量读取磁盘（供核对）", r"\1 process(es) reading the disk heavily (for review)"),

    (r"服务名伪装成版本号、镜像藏在「Microsoft Visual C\+\+ 2017」目录里，这是 2026-11~12 假 DDU 投毒事件的远程入口，可用于任意远程命令执行与二次投放。",
     "The service name masquerades as a version number and the image hides under the "
     "'Microsoft Visual C++ 2017' folder. This is the remote entry used by the fake-DDU "
     "campaign in Nov-Dec 2026; it allows arbitrary remote command execution and re-delivery."),
    (r"服务名伪装成版本号、镜像藏在「Microsoft Visual C\+\+ 2017」目录里。这是 2026-11~12 假 DDU 攻击的远程入口，可远程执行任意命令并重新投放木马。",
     "The service name masquerades as a version number and the image hides under the "
     "'Microsoft Visual C++ 2017' folder. This is the remote entry of the fake-DDU campaign "
     "in Nov-Dec 2026; it can execute arbitrary commands and re-deliver malware."),
    (r"该目录实际是 ScreenConnect 远程控制客户端。2026-11~12 的假 DDU 攻击用它建立持久远控，可远程执行任意命令并重新投放木马。",
     "This folder is actually a ScreenConnect remote-control client. The fake-DDU campaign "
     "in Nov-Dec 2026 used it for persistent remote access, arbitrary command execution and "
     "re-delivery of malware."),
    (r"该目录实际是 ScreenConnect 远程控制客户端，攻击者可用其远程执行命令。建议一键修复（隔离该目录）。",
     "This folder is actually a ScreenConnect remote-control client that allows remote command "
     "execution. Use one-click fix to quarantine the folder."),
    (r"连接目标是本次攻击使用的远程控制中继（端口 8041 / 198\.23\.185\.44），正常软件不会连接这些地址。",
     "The destination is the remote-control relay used in this incident "
     "(port 8041 / 198.23.185.44). Legitimate software does not connect to these addresses."),
    (r"AnyDesk 已卸载，但服务注册项仍在，可能被同名程序利用；建议禁用。",
     "AnyDesk has been uninstalled but its service registration remains; a same-named program "
     "could abuse it. Disabling is recommended."),
    (r"木马或已卸载的远控工具常留下放行规则；即使程序已删除，规则仍会为同名程序预留通道。",
     "Malware and uninstalled remote-control tools often leave allow rules behind; even after "
     "the program is deleted, the rule still opens a path for a same-named program."),
    (r"8041 是 ScreenConnect 远控端口，7070 是 AnyDesk 端口。若你没有使用这些工具，说明有后门在监听。",
     "8041 is the ScreenConnect remote-control port and 7070 is AnyDesk. If you do not use these "
     "tools, a backdoor is listening."),
    (r"端口转发会把本机/内网端口暴露到其他地址，正常软件很少使用；如非你所配置，请删除。",
     "Port proxying exposes local/LAN ports to another address. Legitimate software rarely uses "
     "it; remove it if you did not configure it."),
    (r"Task Scheduler 的 COM 接口可能隐藏该任务；直接读取任务文件发现其 XML 含木马路径或关键字，属于持久化后门。",
     "The Task Scheduler COM API may hide this task; reading the task file directly shows "
     "malware paths or keywords in its XML. It is a persistence backdoor."),
    (r"安装程序退出后未清理的临时目录/文件。多数是正常安装器残留，可手动删除；如不确定来源，先查看目录内容再删，不必一键隔离。",
     "Leftover temp folders/files from installers that did not clean up. Most are normal "
     "installer residue and can be deleted manually; if unsure, inspect the folder first — "
     "no need to quarantine."),
    (r"这些进程在采样窗口内读盘量明显偏高。读盘本身不等于恶意——备份、同步、索引、杀毒扫描都会大量读盘；但如果有你完全不认识的进程在扫盘，就值得查它的来源。本项为 2.5 秒采样窗口内的瞬时峰值，不代表持续占用；无法确认它读了哪些文件，因此只做提示，不判为高危。",
     "These processes read heavily during the sampling window. Heavy disk I/O is not inherently "
     "malicious — backup, sync, indexing and antivirus scans all read a lot; but an unknown "
     "process scanning the disk is worth investigating. The value is a 2.5-second instantaneous "
     "peak, not sustained usage; the tool cannot tell which files were read, so this is info only."),
]



# v1.3.5/v1.3.6 其它未覆盖文案（英文界面同步）
_TEXT_RULES += [
    (r"Windows 许可状态异常：通知模式", "Windows license status abnormal: notification mode"),
    (r"Windows 许可状态异常：(.+)", r"Windows license status abnormal: \1"),
    (r"未激活或非正版状态会导致部分安全更新、Defender 功能受限，也常出现在被精简/篡改的系统镜像上。建议到「设置 → 系统 → 激活」核实。",
     "An inactive or non-genuine license limits some security updates and Defender features, and "
     "often indicates a trimmed or modified system image. Verify under Settings > System > Activation."),
    (r"已识别为你自己安装的矿工程序（(.+?)）。此处仅作连接提示，不会自动结束；若不是你启动的，请排查来源。",
     r"Detected a miner you installed yourself (\1). This is only a connection notice and will "
     r"not be terminated automatically; if you did not start it, investigate its origin."),
    (r"这是已知的挖矿内核文件名。如果是你自己安装的挖矿软件，可忽略；如果不是你装的，请结束进程并排查来源。为防止误杀你自己在用的矿工，本项不参与「一键修复」，可在任务管理器中手动结束。",
     "This is a known mining-kernel filename. If you installed the mining software yourself, you "
     "can ignore it; otherwise terminate the process and investigate. To avoid killing your own "
     "miner, this item is not part of one-click fix; end it manually in Task Manager if needed."),
    (r"本次攻击有窃取钱包密钥的行为。可在「密钥保险库」页把常用钱包地址/私钥/助记词存入本地加密保险库，并在查杀时自动排除，避免误删。",
     "This campaign attempted to steal wallet keys. Add your wallet addresses / private keys / "
     "seed phrases to the local encrypted Key Vault; they are automatically excluded from malware "
     "removal so they are not deleted by mistake."),
    (r"系统记录到 (\d+) 次服务安装，其中 (\d+) 个服务现已不存在",
     r"System log shows \1 service installation(s); \2 no longer exist"),
    (r"取自 Windows 系统日志（事件 7045）。这是「某软件曾安装过系统服务」的直接证据；服务已不在 SCM 中说明已被卸载，此处仅作痕迹留存，供你核对是否符合预期。",
     "Taken from the Windows System log (event 7045). This is direct evidence that some software "
     "installed a system service at some point; services no longer in SCM have been uninstalled. "
     "It is kept as a trace for you to verify against expectations."),
]


def localize_text(text: str) -> str:
    """把生成式中文文案里的常见句式换成英文（仅在英文模式）。"""
    if not is_en() or not text:
        return text
    import re

    out = text
    for pattern, repl in _TEXT_RULES:
        try:
            out = re.sub(pattern, repl, out)
        except Exception:
            continue
    # 常见字段名
    for a, b in (("路径:", "Path:"), ("命令行:", "Command line:"), ("远端 ", "Remote "),
                 ("进程路径：", "Process path: "), ("命中：", "Matched: "),
                 ("任务:", "Task:"), ("状态:", "State:"), ("动作:", "Action:"),
                 ("证据", "Evidence"), ("排除路径:", "Excluded path:"),
                 ("排除进程:", "Excluded process:"), ("服务:", "Service:"),
                 ("入站端口：", "Inbound ports: "), ("命中特征", "Matched indicator")):
        out = out.replace(a, b)
    return out


# --------------------------------------------------------------------------- 静态界面文案映射

UI_MAP = {
    "系统安全体检": "Security Checkup",
    "● 管理员权限": "● Administrator",
    "● 普通权限（只读体检）": "● Standard user (read-only scan)",
    "已提权": "Elevated",
    "以管理员身份运行": "Run as administrator",
    "安全评分": "Security score",
    "尚未检查": "Not scanned yet",
    "待检查": "Pending",
    "🔍  开始安全检查": "🔍  Start scan",
    "🛠  一键修复全部问题": "🛠  Fix all issues",
    "📄  导出检查报告": "📄  Export report",
    "隔离区": "Quarantine",
    "运行目录": "Data folder",
    "运行环境": "Environment",
    "补齐": "Repair",
    "管理员权限": "Administrator",
    "Defender 服务": "Defender service",
    "Defender 策略": "Defender policy",
    "外网暴露": "Internet exposure",
    "密钥保险库": "Key vault",
    "待检测": "Pending",
    "总览": "Overview",
    "问题列表": "Findings",
    "环境自检": "Environment",
    "运行日志": "Log",
    "IoC 数据库": "IoC database",
    "等级": "Severity",
    "类别": "Category",
    "问题": "Issue",
    "状态": "State",
    "检查项": "Check",
    "说明": "Details",
    "详情与证据": "Details & evidence",
    "修复此项": "Fix this",
    "名称": "Label",
    "类型": "Type",
    "值（掩码）": "Value (masked)",
    "加入时间": "Added",
    "＋ 添加密钥": "＋ Add key",
    "检查泄露": "Check leaks",
    "删除选中": "Remove selected",
    "打开目录": "Open folder",
    "就绪": "Ready",
    "正常": "OK",
    "注意": "Warn",
    "异常": "Fail",
    "已处理": "Resolved",
    "待处理": "Pending",
    "安全": "Safe",
    "危险": "Danger",
    "严重": "Critical",
    "提示": "Info",
    "高危": "High",
    "中危": "Medium",
    "低危": "Low",
    "联络与反馈": "Contact & feedback",
    "联络与反馈  ›": "Contact & feedback  ›",
    "查看联系方式  ›": "Contact details  ›",
    "作者": "Author",
    "已复制": "Copied",
    "邮箱": "Email",
    "公众号": "WeChat",
}

UI_MAP["保险库仅保存在本机 %LOCALAPPDATA%\\SFguardVault，使用 Windows DPAPI 按当前用户加密；"
       "不联网、不上传，打包程序目录不会带走它。查杀时会自动排除库中的密钥。"] = (
    "The vault lives only in %LOCALAPPDATA%\\SFguardVault and is encrypted with Windows DPAPI "
    "for the current user. It never goes online, is never uploaded, and is not included when the "
    "program folder is packaged. Keys in the vault are excluded from malware removal.")

STATUS_MAP = {"ok": ("正常", "OK"), "warn": ("注意", "Warn"), "fail": ("异常", "Fail")}


def env_status(code: str) -> str:
    zh, en = STATUS_MAP.get(code, (code, code))
    return en if is_en() else zh


def translate_widgets(widget) -> None:
    """递归把控件上的中文静态文案替换成英文（仅英文模式）。"""
    if not is_en():
        return
    try:
        children = widget.winfo_children()
    except Exception:
        return
    for child in children:
        try:
            text = child.cget("text")
        except Exception:
            text = None
        if isinstance(text, str):
            mapped = UI_MAP.get(text)
            if mapped is None:
                mapped = text
                for zh, en in UI_MAP.items():
                    if zh in mapped and len(zh) >= 2:
                        mapped = mapped.replace(zh, en)
            if mapped is not None and mapped != text:
                try:
                    child.configure(text=mapped)
                except Exception:
                    pass
        translate_widgets(child)


def translate_tabs(nb) -> None:
    if not is_en():
        return
    try:
        for tab_id in nb.tabs():
            text = nb.tab(tab_id, "text")
            mapped = UI_MAP.get(text)
            if mapped:
                nb.tab(tab_id, text=mapped)
    except Exception:
        pass


def install_messagebox_localization() -> None:
    """让 messagebox/对话框自动走翻译（中文键 -> 英文）。"""
    from tkinter import messagebox as mb

    def wrap(func):
        def inner(title=None, message=None, **kw):
            if title is not None:
                title = localize_text(str(title))
            if message is not None:
                message = localize_text(str(message))
            return func(title, message, **kw)

        return inner

    for name in ("showinfo", "showwarning", "showerror", "askyesno", "askokcancel"):
        if hasattr(mb, name):
            setattr(mb, name, wrap(getattr(mb, name)))
