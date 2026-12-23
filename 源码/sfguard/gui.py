"""Tkinter 桌面界面."""

from __future__ import annotations

import os
import queue
import threading
import tkinter as tk
from datetime import datetime
from tkinter import messagebox, ttk

from . import APP_TITLE, APP_VERSION, i18n, ioc, support
from .fixer import Fixer
from .report import build_json, save_reports
from .scanner import SEVERITY_LABEL, Scanner, ScanResult
from .util import (
    Logger,
    data_root,
    elevate,
    hide_console,
    is_admin,
    open_folder,
    quarantine_dir,
    report_dir,
    run_cmd,
    run_ps,
    username,
)

BG = "#0d1117"
PANEL = "#151b24"
PANEL2 = "#1b2330"
BORDER = "#253141"
TEXT = "#e6edf3"
MUTED = "#8b98a9"
ACCENT = "#2f81f7"
OK = "#3fb950"
WARN = "#d29922"
CRIT = "#f85149"
ORANGE = "#db6d28"

class TrVar(tk.StringVar):
    """状态栏变量：英文模式下自动把常见中文句式翻成英文。"""

    def set(self, value):
        try:
            value = i18n.localize_text(str(value))
        except Exception:
            pass
        super().set(value)


SEV_UI = {
    "critical": (CRIT, "严重"),
    "high": (ORANGE, "高危"),
    "medium": (WARN, "中危"),
    "low": ("#58a6ff", "低危"),
    "info": (MUTED, "提示"),
}
ENV_UI = {"ok": (OK, "正常"), "warn": (WARN, "注意"), "fail": (CRIT, "异常")}


class App:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.queue: queue.Queue = queue.Queue()
        self.result: ScanResult | None = None
        self.fix_outcomes = []
        self.busy = False
        self.selected_finding = None

        self.logger = Logger(echo=False)
        self.logger._write_orig = self.logger._write

        def _write(level, msg, _orig=self.logger._write_orig):
            _orig(level, msg)
            self.queue.put(("log", msg))

        self.logger._write = _write  # type: ignore[method-assign]

        self._build_style()
        self._build_ui()
        self._localize_ui()
        self._refresh_vault()
        if os.environ.get("SFGUARD_START_TAB") == "vault":
            self.root.after(1500, lambda: self.nb.select(self.tab_vault))
        if os.environ.get("SFGUARD_TOGGLE_ONCE") == "1":
            self.root.after(2500, self.switch_language)
        if os.environ.get("SFGUARD_OPEN_SUPPORT") == "1":
            self.root.after(2200, self.open_support)
        self._pump()
        self.root.after(400, lambda: self.start_scan(quick=False))
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

    # ------------------------------------------------------------------ 样式
    def _build_style(self):
        self.root.configure(bg=BG)
        self.root.title("SFguard")
        self.root.geometry("1160x780")
        self.root.minsize(1020, 680)
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except Exception:
            pass
        style.configure(".", background=BG, foreground=TEXT, fieldbackground=PANEL2,
                        bordercolor=BORDER, font=("Microsoft YaHei UI", 10))
        style.configure("TFrame", background=BG)
        style.configure("Panel.TFrame", background=PANEL, relief="flat")
        style.configure("TLabel", background=BG, foreground=TEXT)
        style.configure("Panel.TLabel", background=PANEL, foreground=TEXT)
        style.configure("Muted.TLabel", background=BG, foreground=MUTED, font=("Microsoft YaHei UI", 9))
        style.configure("PanelMuted.TLabel", background=PANEL, foreground=MUTED, font=("Microsoft YaHei UI", 9))
        style.configure("H1.TLabel", background=BG, foreground=TEXT, font=("Microsoft YaHei UI", 17, "bold"))
        style.configure("H2.TLabel", background=PANEL, foreground=TEXT, font=("Microsoft YaHei UI", 11, "bold"))
        style.configure("TButton", background=PANEL2, foreground=TEXT, borderwidth=0,
                        focuscolor=PANEL2, padding=(12, 8))
        style.map("TButton",
                  background=[("active", "#243044"), ("disabled", "#161d27")],
                  foreground=[("disabled", "#55606f")])
        style.configure("Accent.TButton", background=ACCENT, foreground="#ffffff",
                        font=("Microsoft YaHei UI", 10, "bold"))
        style.map("Accent.TButton", background=[("active", "#4b93f8"), ("disabled", "#1f3552")])
        style.configure("Danger.TButton", background="#8f2f2f", foreground="#ffffff",
                        font=("Microsoft YaHei UI", 10, "bold"))
        style.map("Danger.TButton", background=[("active", "#b03a3a"), ("disabled", "#3a2222")])
        style.configure("TNotebook", background=BG, borderwidth=0)
        style.configure("TNotebook.Tab", background=PANEL, foreground=MUTED,
                        padding=(16, 9), borderwidth=0)
        style.map("TNotebook.Tab",
                  background=[("selected", PANEL2)],
                  foreground=[("selected", TEXT)])
        style.configure("Treeview", background=PANEL, fieldbackground=PANEL,
                        foreground=TEXT, borderwidth=0, rowheight=27,
                        font=("Microsoft YaHei UI", 9))
        style.configure("Treeview.Heading", background=PANEL2, foreground=MUTED,
                        borderwidth=0, font=("Microsoft YaHei UI", 9, "bold"))
        style.map("Treeview", background=[("selected", "#26405f")],
                  foreground=[("selected", "#ffffff")])
        style.configure("Horizontal.TProgressbar", background=ACCENT,
                        troughcolor=PANEL2, borderwidth=0, thickness=6)

    # ------------------------------------------------------------------ 布局
    def _build_ui(self):
        root = self.root
        header = tk.Frame(root, bg=PANEL, height=76)
        header.pack(fill="x", side="top")
        header.pack_propagate(False)

        title_box = tk.Frame(header, bg=PANEL)
        title_box.pack(side="left", padx=22, pady=12)
        tk.Label(title_box, text="SFguard", bg=PANEL, fg=TEXT,
                 font=("Microsoft YaHei UI", 18, "bold")).pack(anchor="w")
        tk.Label(title_box, text="系统安全体检",
                 bg=PANEL, fg=MUTED, font=("Microsoft YaHei UI", 9)).pack(anchor="w")

        right = tk.Frame(header, bg=PANEL)
        right.pack(side="right", padx=18)
        self.admin_var = tk.StringVar()
        self._admin_badge = tk.Label(right, textvariable=self.admin_var, bg=PANEL2, fg=WARN,
                                     font=("Microsoft YaHei UI", 9), padx=10, pady=4)
        self._admin_badge.pack(side="left", padx=(0, 10))
        self.elevate_btn = ttk.Button(right, text="以管理员身份运行", style="Accent.TButton",
                                      command=self.on_elevate)
        self.elevate_btn.pack(side="left")
        self.lang_btn = ttk.Button(right, text=i18n.t("btn_lang"), width=8,
                                   command=self.switch_language)
        self.lang_btn.pack(side="left", padx=(8, 0))
        self._refresh_admin_badge()

        body = tk.Frame(root, bg=BG)
        body.pack(fill="both", expand=True, padx=16, pady=12)

        # 左栏
        left = tk.Frame(body, bg=BG, width=310)
        left.pack(side="left", fill="y", padx=(0, 12))
        left.pack_propagate(False)

        card = tk.Frame(left, bg=PANEL, highlightthickness=1, highlightbackground=BORDER)
        card.pack(fill="x")
        tk.Label(card, text="安全评分", bg=PANEL, fg=MUTED,
                 font=("Microsoft YaHei UI", 9)).pack(anchor="w", padx=18, pady=(14, 0))
        self.score_canvas = tk.Canvas(card, width=240, height=132, bg=PANEL, highlightthickness=0)
        self.score_canvas.pack(pady=(2, 0))
        self.level_label = tk.Label(card, text="尚未检查", bg=PANEL, fg=MUTED,
                                    font=("Microsoft YaHei UI", 12, "bold"))
        self.level_label.pack(pady=(0, 4))
        self.count_label = tk.Label(card, text="", bg=PANEL, fg=MUTED,
                                    font=("Microsoft YaHei UI", 9), justify="center")
        self.count_label.pack(pady=(0, 10))
        self._draw_score(None)

        btns = tk.Frame(left, bg=BG)
        btns.pack(fill="x", pady=(12, 0))
        self.scan_btn = ttk.Button(btns, text="🔍  开始安全检查", style="Accent.TButton",
                                   command=lambda: self.start_scan())
        self.scan_btn.pack(fill="x", pady=(0, 8), ipady=4)
        self.fix_btn = ttk.Button(btns, text="🛠  一键修复全部问题", style="Danger.TButton",
                                  command=self.on_fix_all)
        self.fix_btn.pack(fill="x", pady=(0, 8), ipady=4)
        self.export_btn = ttk.Button(btns, text="📄  导出检查报告", command=self.on_export)
        self.export_btn.pack(fill="x", pady=(0, 8))
        row = tk.Frame(btns, bg=BG)
        row.pack(fill="x")
        ttk.Button(row, text="隔离区", command=self.on_open_quarantine).pack(side="left", expand=True, fill="x", padx=(0, 4))
        ttk.Button(row, text="运行目录", command=lambda: open_folder(data_root())).pack(side="left", expand=True, fill="x", padx=(4, 0))

        env_card = tk.Frame(left, bg=PANEL, highlightthickness=1, highlightbackground=BORDER)
        env_card.pack(fill="both", expand=True, pady=(12, 0))
        head = tk.Frame(env_card, bg=PANEL)
        head.pack(fill="x", padx=14, pady=(12, 6))
        tk.Label(head, text="运行环境", bg=PANEL, fg=TEXT,
                 font=("Microsoft YaHei UI", 10, "bold")).pack(side="left")
        ttk.Button(head, text="补齐", command=self.on_provision, width=6).pack(side="right")
        self.env_frame = tk.Frame(env_card, bg=PANEL)
        self.env_frame.pack(fill="both", expand=True, padx=14, pady=(0, 12))
        self.env_labels = {}
        for key, name in (("admin", "管理员权限"), ("defender-svc", "Defender 服务"),
                          ("defender-policy", "Defender 策略"), ("exposure", "外网暴露"),
                          ("vault", "密钥保险库")):
            rowf = tk.Frame(self.env_frame, bg=PANEL)
            rowf.pack(fill="x", pady=1)
            dot = tk.Label(rowf, text="●", bg=PANEL, fg=MUTED, font=("Segoe UI", 8))
            dot.pack(side="left")
            tk.Label(rowf, text=name, bg=PANEL, fg=TEXT, font=("Microsoft YaHei UI", 8),
                     anchor="w").pack(side="left", padx=(6, 0))
            val = tk.Label(rowf, text="待检测", bg=PANEL, fg=MUTED, font=("Microsoft YaHei UI", 8),
                           anchor="e")
            val.pack(side="right")
            self.env_labels[key] = (dot, val)

        # 右栏
        right_box = tk.Frame(body, bg=BG)
        right_box.pack(side="left", fill="both", expand=True)

        self.nb = ttk.Notebook(right_box)
        self.nb.pack(fill="both", expand=True)

        # 总览
        self.tab_overview = tk.Frame(self.nb, bg=PANEL)
        self.nb.add(self.tab_overview, text="总览")
        self.support_bar = tk.Frame(self.tab_overview, bg=PANEL2)
        self.support_bar.pack(fill="x", side="bottom")
        self.support_link = tk.Label(
            self.support_bar, text="联络与反馈", bg=PANEL2, fg=ACCENT,
            font=("Microsoft YaHei UI", 10, "bold"), cursor="hand2", padx=14, pady=10)
        self.support_link.pack(side="left")
        self.support_link.bind("<Button-1>", lambda _e: self.open_support())
        tk.Label(self.support_bar, text=f"{i18n.t('support_author')} {support.AUTHOR}",
                 bg=PANEL2, fg=MUTED, font=("Microsoft YaHei UI", 9)).pack(side="left", padx=(0, 14))
        self.support_contact = tk.Label(
            self.support_bar, text="查看联系方式  ›", bg=PANEL2, fg=MUTED,
            font=("Microsoft YaHei UI", 9), cursor="hand2", padx=14)
        self.support_contact.pack(side="right")
        self.support_contact.bind("<Button-1>", lambda _e: self.open_support())

        self.overview_text = tk.Text(self.tab_overview, bg=PANEL, fg=TEXT, bd=0,
                                     font=("Microsoft YaHei UI", 10), wrap="word",
                                     padx=26, pady=20, insertbackground=TEXT)
        self.overview_text.pack(fill="both", expand=True)
        self._set_overview_welcome()

        # 问题
        self.tab_issues = tk.Frame(self.nb, bg=PANEL)
        self.nb.add(self.tab_issues, text="问题列表")
        cols = ("sev", "cat", "title", "status")
        self.tree = ttk.Treeview(self.tab_issues, columns=cols, show="headings", selectmode="browse")
        self.tree.heading("sev", text="等级")
        self.tree.heading("cat", text="类别")
        self.tree.heading("title", text="问题")
        self.tree.heading("status", text="状态")
        self.tree.column("sev", width=64, anchor="center", stretch=False)
        self.tree.column("cat", width=80, anchor="center", stretch=False)
        self.tree.column("status", width=84, anchor="center", stretch=False)
        self.tree.column("title", width=520, anchor="w")
        for sev, (color, _) in SEV_UI.items():
            self.tree.tag_configure(sev, foreground=color)
        vsb = ttk.Scrollbar(self.tab_issues, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.pack(side="top", fill="both", expand=True, padx=(12, 0), pady=(12, 0))
        vsb.place(in_=self.tree, relx=1.0, rely=0, relheight=1.0, anchor="ne")
        self.tree.bind("<<TreeviewSelect>>", self.on_select_issue)

        detail_box = tk.Frame(self.tab_issues, bg=PANEL2, height=190)
        detail_box.pack(fill="x", side="bottom", padx=12, pady=(8, 12))
        detail_box.pack_propagate(False)
        dhead = tk.Frame(detail_box, bg=PANEL2)
        dhead.pack(fill="x", padx=12, pady=(8, 0))
        tk.Label(dhead, text="详情与证据", bg=PANEL2, fg=MUTED,
                 font=("Microsoft YaHei UI", 9, "bold")).pack(side="left")
        self.fix_one_btn = ttk.Button(dhead, text="修复此项", command=self.on_fix_selected)
        self.fix_one_btn.pack(side="right")
        self.exclude_btn = ttk.Button(dhead, text=i18n.t("exclude_btn"),
                                      command=self.on_exclude_selected)
        self.exclude_btn.pack(side="right", padx=(0, 8))
        self.detail_text = tk.Text(detail_box, bg=PANEL2, fg=TEXT, bd=0,
                                   font=("Consolas", 9), wrap="word", padx=12, pady=8,
                                   height=8, insertbackground=TEXT)
        self.detail_text.pack(fill="both", expand=True)
        self.detail_text.configure(state="disabled")

        # 环境
        self.tab_env = tk.Frame(self.nb, bg=PANEL)
        self.nb.add(self.tab_env, text="环境自检")
        self.env_tree = ttk.Treeview(self.tab_env, columns=("name", "state", "detail"),
                                     show="headings", selectmode="browse")
        self.env_tree.heading("name", text="检查项")
        self.env_tree.heading("state", text="状态")
        self.env_tree.heading("detail", text="说明")
        self.env_tree.column("name", width=180, anchor="w", stretch=False)
        self.env_tree.column("state", width=80, anchor="center", stretch=False)
        self.env_tree.column("detail", width=560, anchor="w")
        self.env_tree.tag_configure("ok", foreground=OK)
        self.env_tree.tag_configure("warn", foreground=WARN)
        self.env_tree.tag_configure("fail", foreground=CRIT)
        self.env_tree.pack(fill="both", expand=True, padx=12, pady=12)

        # 日志
        self.tab_log = tk.Frame(self.nb, bg=PANEL)
        self.nb.add(self.tab_log, text="运行日志")
        self.log_text = tk.Text(self.tab_log, bg=PANEL, fg="#b9c6d6", bd=0,
                                font=("Consolas", 9), wrap="word", padx=14, pady=12,
                                insertbackground=TEXT)
        self.log_text.pack(fill="both", expand=True)
        self.log_text.tag_configure("ok", foreground=OK)
        self.log_text.tag_configure("warn", foreground=WARN)
        self.log_text.tag_configure("error", foreground=CRIT)

        # IoC
        self.tab_ioc = tk.Frame(self.nb, bg=PANEL)
        self.nb.add(self.tab_ioc, text="IoC 数据库")
        ioc_text = tk.Text(self.tab_ioc, bg=PANEL, fg="#c8d4e2", bd=0,
                           font=("Consolas", 9), wrap="word", padx=18, pady=14)
        ioc_text.pack(fill="both", expand=True)
        if i18n.is_en():
            lines = ["IoC database — fake-DDU trojan family", "=" * 60, "", "[SHA-256]"]
            for digest, (name, note) in ioc.KNOWN_HASHES.items():
                lines.append(f"{digest.upper()}")
                lines.append(f"    {name}  —  {note}")
            lines.append("")
            lines.append("[Persistence]")
            lines.append(r"Scheduled task  \Windows Update Health Handler   (every 5 min)")
            for key, hive in ioc.RUN_KEYS[:3]:
                lines.append(f"{hive}\\{key}")
                lines.append("    SECIDNWFZ / WindowsCacheManager")
            lines.append("")
            lines.append("[Path markers]")
            for m in ioc.IOC_DIR_MARKERS:
                lines.append("%LOCALAPPDATA%" + m)
            lines.append(r"Content files: .o(contains Running) / .p / .src / wsc.cmd / wsc.ps1")
            lines.append("")
            lines.append("[Network]")
            lines.append("127.0.0.1:61160  Stratum proxy      0.0.0.0:42842  miner API")
            lines.append("fast-dl.dx04-1997.workers.dev/ddu-18.1.6.0.zip")
            lines.append("")
            lines.append("[Command line]")
            for m in ioc.CMD_MARKERS:
                lines.append("  " + m)
            lines.append("")
            lines.append("[Additional: third-party 'software protection' kernel driver residue]")
            lines.append("Note: some industry clients ship a vendor-signed kernel 'protection' driver.")
            lines.append("      After the client is uninstalled the driver and its service entry often")
            lines.append("      remain, and cannot be removed while the kernel holds the image.")
            lines.append("      Only behaviour is recorded here — vendor / product / service names are")
            lines.append("      anonymised on purpose.")
            lines.append("Driver    <system32>\\drivers\\*protect*.sys")
            lines.append("          Microsoft WHQL-compatible signature, so AV usually ignores it")
            lines.append("Service   svchost.exe -k <custom service group>    runs as SYSTEM")
            lines.append("Install   System log 7045: <name> Maintenance Service")
            lines.append("Paths     Program Files (x86)\\<vendor>Protector\\")
            lines.append("          %APPDATA%\\Microsoft\\Installer\\{GUID} (also under C:\\Users\\Public\\Roaming)")
            lines.append("          %TEMP%\\<product>ReSetTool\\    %WINDIR%\\<product>AccountDB.ini")
            lines.append("Behaviour full-disk reading on startup; service entry survives uninstall")
            lines.append("Fix       1) sc stop/delete + remove service key  2) register boot-time delete")
            lines.append("          3) reboot and re-scan")
            lines.append("Warning   A mapped driver cannot be deleted at runtime; force-deleting it can")
            lines.append("          break kernel integrity and cause a BSOD.")
        else:
            lines = ["本次「假 DDU 投毒 → 隐藏挖矿木马」事件特征库", "=" * 60, "", "【SHA-256】"]
            for digest, (name, note) in ioc.KNOWN_HASHES.items():
                lines.append(f"{digest.upper()}")
                lines.append(f"    {name}  —  {note}")
            lines.append("")
            lines.append("【持久化】")
            lines.append(r"计划任务  \Windows Update Health Handler   （每 5 分钟）")
            for key, hive in ioc.RUN_KEYS[:3]:
                lines.append(f"{hive}\\{key}")
                lines.append("    SECIDNWFZ / WindowsCacheManager")
            lines.append("")
            lines.append("【路径特征】")
            for m in ioc.IOC_DIR_MARKERS:
                lines.append("%LOCALAPPDATA%" + m)
            lines.append(r"内容文件：.o(内容 Running) / .p / .src / wsc.cmd / wsc.ps1")
            lines.append("")
            lines.append("【网络】")
            lines.append("127.0.0.1:61160  Stratum 代理      0.0.0.0:42842  矿工 API")
            lines.append("fast-dl.dx04-1997.workers.dev/ddu-18.1.6.0.zip")
            lines.append("")
            lines.append("【命令行】")
            for m in ioc.CMD_MARKERS:
                lines.append("  " + m)
            lines.append("")
            lines.append("【补充：第三方「软件保护」内核驱动残留（白签名滥用）】")
            lines.append("说明：个别行业客户端会随安装包附带厂商签名的内核级「软件保护」驱动。")
            lines.append("      卸载客户端后，驱动文件与服务注册项经常残留，且运行期无法删除。")
            lines.append("      此节只记录行为特征，厂商名 / 产品名 / 服务名均已匿名处理。")
            lines.append("驱动      <system32>\\drivers\\*protect*.sys")
            lines.append("          带微软 WHQL 兼容签名，杀软通常不拦（白签名滥用）")
            lines.append("服务      svchost.exe -k <自定义服务组名>    SYSTEM 权限常驻")
            lines.append("安装记录  系统日志 7045：<名称> Maintenance Service")
            lines.append("落点      Program Files (x86)\\<厂商>Protector\\")
            lines.append("          %APPDATA%\\Microsoft\\Installer\\{GUID}（C:\\Users\\Public\\Roaming 有同项）")
            lines.append("          %TEMP%\\<产品>ReSetTool\\    %WINDIR%\\<产品>AccountDB.ini")
            lines.append("行为      客户端启动时有整盘扫描迹象；卸载后服务项仍登记，驱动镜像留在内核")
            lines.append("处置      ① sc stop/delete 并删服务注册表项 → ② 登记开机前删除 → ③ 重启后复检")
            lines.append("注意      驱动被内核映射时运行期删不掉；硬删会破坏内核完整性，可能导致蓝屏")
        ioc_text.insert("1.0", "\n".join(lines))
        ioc_text.configure(state="disabled")

        # 密钥保险库
        self.tab_vault = tk.Frame(self.nb, bg=PANEL)
        self.nb.add(self.tab_vault, text="密钥保险库")

        vhead = tk.Frame(self.tab_vault, bg=PANEL)
        vhead.pack(fill="x", padx=14, pady=(12, 4))
        self.vault_status = tk.StringVar(value="正在读取保险库…")
        tk.Label(vhead, textvariable=self.vault_status, bg=PANEL, fg=MUTED,
                 font=("Microsoft YaHei UI", 9), justify="left", anchor="w").pack(side="left")

        vbtns = tk.Frame(self.tab_vault, bg=PANEL)
        vbtns.pack(fill="x", padx=14, pady=4)
        ttk.Button(vbtns, text="＋ 添加密钥", style="Accent.TButton",
                   command=self.on_vault_add).pack(side="left", padx=(0, 6))
        ttk.Button(vbtns, text="检查泄露", command=self.on_vault_check).pack(side="left", padx=6)
        ttk.Button(vbtns, text="删除选中", command=self.on_vault_remove).pack(side="left", padx=6)
        ttk.Button(vbtns, text="打开目录", command=self.on_vault_open).pack(side="left", padx=6)

        vcols = ("label", "kind", "value", "added")
        self.vault_tree = ttk.Treeview(self.tab_vault, columns=vcols, show="headings",
                                       selectmode="browse")
        self.vault_tree.heading("label", text="名称")
        self.vault_tree.heading("kind", text="类型")
        self.vault_tree.heading("value", text="值（掩码）")
        self.vault_tree.heading("added", text="加入时间")
        self.vault_tree.column("label", width=200, anchor="w")
        self.vault_tree.column("kind", width=120, anchor="center", stretch=False)
        self.vault_tree.column("value", width=240, anchor="w", stretch=False)
        self.vault_tree.column("added", width=160, anchor="center", stretch=False)
        vsb2 = ttk.Scrollbar(self.tab_vault, orient="vertical", command=self.vault_tree.yview)
        self.vault_tree.configure(yscrollcommand=vsb2.set)
        self.vault_tree.pack(fill="both", expand=True, padx=14, pady=(4, 8))
        vsb2.place(in_=self.vault_tree, relx=1.0, rely=0, relheight=1.0, anchor="ne")

        tk.Label(self.tab_vault, text="保险库仅保存在本机 %LOCALAPPDATA%\\SFguardVault，"
                                      "使用 Windows DPAPI 按当前用户加密；不联网、不上传，"
                                      "打包程序目录不会带走它。查杀时会自动排除库中的密钥。",
                 bg=PANEL, fg=MUTED, font=("Microsoft YaHei UI", 8), justify="left",
                 wraplength=760, anchor="w").pack(fill="x", padx=14, pady=(0, 10))

        # 状态栏
        footer = tk.Frame(root, bg=PANEL, height=40)
        footer.pack(fill="x", side="bottom")
        footer.pack_propagate(False)
        self.progress = ttk.Progressbar(footer, mode="determinate", maximum=100)
        self.progress.pack(side="right", padx=16, pady=16, fill="x", expand=True)
        self.status_var = TrVar(value=i18n.t("ready"))
        tk.Label(footer, textvariable=self.status_var, bg=PANEL, fg=MUTED,
                 font=("Microsoft YaHei UI", 9), anchor="w").pack(side="left", padx=16)
        tk.Label(footer, text=f"v{APP_VERSION}", bg=PANEL, fg="#56606f",
                 font=("Microsoft YaHei UI", 9)).pack(side="right", padx=(0, 16))

    # ------------------------------------------------------------------ 小部件行为
    def _refresh_admin_badge(self):
        if is_admin():
            self.admin_var.set(i18n.t("badge_admin"))
            self._admin_badge.configure(fg=OK)
            self.elevate_btn.state(["disabled"])
            self.elevate_btn.configure(text=i18n.t("badge_elevated"))
        else:
            self.admin_var.set(i18n.t("badge_user"))
            self._admin_badge.configure(fg=WARN)

    def _draw_score(self, score):
        c = self.score_canvas
        c.delete("all")
        cx, cy, r = 120, 84, 62
        c.create_oval(cx - r, cy - r, cx + r, cy + r, outline="#232e3d", width=12)
        if score is None:
            c.create_text(cx, cy - 6, text="--", fill=MUTED, font=("Segoe UI", 34, "bold"))
            c.create_text(cx, cy + 26, text=i18n.t("score_pending"), fill=MUTED, font=("Microsoft YaHei UI", 9))
            return
        color = OK if score >= 95 else (WARN if score >= 80 else (ORANGE if score >= 55 else CRIT))
        extent = -359.9 * score / 100
        c.create_arc(cx - r, cy - r, cx + r, cy + r, start=90, extent=extent,
                     outline=color, width=12, style="arc")
        c.create_text(cx, cy - 8, text=str(score), fill=color, font=("Segoe UI", 36, "bold"))
        c.create_text(cx, cy + 28, text="/ 100", fill=MUTED, font=("Microsoft YaHei UI", 9))

    def _set_overview_welcome(self):
        self.overview_text.configure(state="normal")
        self.overview_text.delete("1.0", "end")
        self.overview_text.insert("end", self._overview_content(None))
        self.overview_text.configure(state="disabled")

    def _overview_content(self, result: ScanResult | None) -> str:
        if result is None:
            return i18n.t("ov_welcome")
        s = result.summary
        lines = []
        lines.append(i18n.t("ov_done", score=result.score, level=i18n.level_label(result.score)))
        lines.append(i18n.t("ov_counts", c=s.get("critical", 0), h=s.get("high", 0),
                            m=s.get("medium", 0), l=s.get("low", 0), i=s.get("info", 0)))
        lines.append("  " + "─" * 58 + "\n")
        if not result.findings:
            lines.append(i18n.t("ov_clean"))
            lines.append(i18n.t("ov_clean_tip"))
        else:
            lines.append(i18n.t("ov_priority"))
            shown = 0
            for f in result.findings:
                if f.severity not in ("critical", "high") or f.status in ("已处理", "Resolved"):
                    continue
                label = i18n.severity(f.severity)
                lines.append(f"   • [{label}] {i18n.localize_text(f.title)}\n")
                shown += 1
                if shown >= 8:
                    break
            if shown == 0:
                lines.append(i18n.t("ov_only_low"))
            lines.append(i18n.t("ov_fix_hint"))
        st = result.stats
        lines.append("\n  " + "─" * 58 + "\n")
        lines.append(i18n.t("ov_stats", p=st.get("进程数", 0), t=st.get("计划任务数", 0),
                            s=st.get("服务数", 0), f=st.get("扫描文件数", 0),
                            h=st.get("计算哈希文件数", 0), sec=st.get("耗时秒", 0)))
        lines.append(i18n.t("ov_time", time=f"{datetime.now():%Y-%m-%d %H:%M:%S}"))
        return "".join(lines)

    # ------------------------------------------------------------------ 事件循环
    def _pump(self):
        try:
            while True:
                kind, payload = self.queue.get_nowait()
                try:
                    if kind == "log":
                        self._append_log(payload)
                    elif kind == "status":
                        self.status_var.set(payload)
                    elif kind == "progress":
                        self.progress["value"] = payload
                    elif kind == "scan_done":
                        self._on_scan_done(payload)
                    elif kind == "fix_done":
                        self._on_fix_done(payload)
                    elif kind == "env_done":
                        self._apply_env(payload)
                    elif kind == "error":
                        self._set_busy(False)
                        messagebox.showerror("出错了", str(payload))
                except Exception as exc:
                    self.logger.error(f"界面更新异常：{exc}")
        except queue.Empty:
            pass
        self.root.after(120, self._pump)

    def _append_log(self, msg: str):
        self.log_text.insert("end", msg + "\n")
        if "ERROR" in msg:
            self.log_text.tag_add("error", "end-2l", "end-1c")
        elif "[ OK ]" in msg:
            self.log_text.tag_add("ok", "end-2l", "end-1c")
        elif "[WARN]" in msg:
            self.log_text.tag_add("warn", "end-2l", "end-1c")
        self.log_text.see("end")

    def _set_busy(self, busy: bool):
        self.busy = busy
        state = ["disabled"] if busy else ["!disabled"]
        for btn in (self.scan_btn, self.fix_btn, self.export_btn, self.fix_one_btn, self.exclude_btn):
            btn.state(state)
        if not busy:
            self.fix_btn.state(["disabled"] if not (self.result and self.result.fixable) else ["!disabled"])
            self._refresh_selection_buttons()

    # ------------------------------------------------------------------ 扫描
    def start_scan(self, quick: bool = False):
        if self.busy:
            return
        self._set_busy(True)
        self.status_var.set(i18n.t("scan_running"))
        self.progress["value"] = 3
        self.nb.select(self.tab_log)

        def worker():
            try:
                scanner = Scanner(self.logger)
                result = scanner.run(quick=quick)
                self.queue.put(("scan_done", result))
            except Exception as exc:
                self.queue.put(("error", f"体检失败：{exc}"))

        threading.Thread(target=worker, daemon=True).start()

    def _on_scan_done(self, result: ScanResult):
        self.result = result
        self._set_busy(False)
        self.progress["value"] = 100
        self.status_var.set(i18n.t("scan_done", score=result.score, level=i18n.level_label(result.score)))
        self._draw_score(result.score)
        self.level_label.configure(
            text=i18n.level_label(result.score),
            fg=OK if result.score >= 95 else (WARN if result.score >= 80 else (ORANGE if result.score >= 55 else CRIT)))
        s = result.summary
        self.count_label.configure(
            text=(f"{i18n.t('level_severe')} {s['critical']} · {i18n.severity('high')} {s['high']} · "
                  f"{i18n.severity('medium')} {s['medium']} · {i18n.severity('info')} {s['info']}"))

        self.overview_text.configure(state="normal")
        self.overview_text.delete("1.0", "end")
        self.overview_text.insert("end", self._overview_content(result))
        self.overview_text.configure(state="disabled")

        self.tree.delete(*self.tree.get_children())
        self.selected_finding = None
        for f in result.findings:
            status_text = i18n.t("status_excluded") if f.excluded else i18n.status_label(f.status)
            self.tree.insert("", "end", iid=f.id,
                             values=(i18n.severity(f.severity),
                                     i18n.category(f.category), i18n.localize_text(f.title),
                                     status_text),
                             tags=(f.severity,))
        self._apply_env(result.env_checks)
        self._vault_scan_note = self._build_vault_scan_note(result)
        self._refresh_vault()
        self._set_busy(False)
        start_tab = os.environ.get("SFGUARD_START_TAB")
        if start_tab == "vault":
            self.nb.select(self.tab_vault)
        elif start_tab == "overview":
            self.nb.select(self.tab_overview)
        elif result.findings:
            self.nb.select(self.tab_issues)
        else:
            self.nb.select(self.tab_overview)

    def on_select_issue(self, _event=None):
        sel = self.tree.selection()
        if not sel or not self.result:
            return
        fid = sel[0]
        finding = next((f for f in self.result.findings if f.id == fid), None)
        self.selected_finding = finding
        if not finding:
            return
        status_text = i18n.t("status_excluded") if finding.excluded else i18n.status_label(finding.status)
        text = [i18n.localize_text(finding.title), "",
                f"{i18n.t('col_sev')}: {i18n.severity(finding.severity)}    "
                f"{i18n.t('col_cat')}: {i18n.category(finding.category)}    "
                f"{i18n.t('col_status')}: {status_text}", "",
                i18n.localize_text(finding.detail), ""]
        if finding.evidence:
            text.append("— " + i18n.t("detail_title") + " —")
            text.append(i18n.localize_text(finding.evidence))
        if finding.fix_result:
            text.append("")
            text.append("— " + i18n.t("status_handled") + " —")
            text.append(finding.fix_result)
        self.detail_text.configure(state="normal")
        self.detail_text.delete("1.0", "end")
        self.detail_text.insert("1.0", "\n".join(text))
        self.detail_text.configure(state="disabled")
        self._refresh_selection_buttons()

    @staticmethod
    def _build_vault_scan_note(result) -> str:
        """把"异常扫盘 / 密钥命中"的结果摘要出来，显示在密钥保险库页。"""
        if not result:
            return ""
        hit = next((f for f in result.findings if f.id == "guard-vault-hit"), None)
        if hit:
            return i18n.t("vault_scan_hit", title=hit.title)
        scan = next((f for f in result.findings if f.id == "guard-disk-scan"), None)
        if scan:
            return i18n.t("vault_scan_info", title=scan.title)
        return i18n.t("vault_scan_none")

    def _apply_env(self, checks):
        self.env_checks = checks
        self.env_tree.delete(*self.env_tree.get_children())
        for c in checks:
            color = ENV_UI.get(c.status, (MUTED, ""))[0]
            label = i18n.env_status(c.status)
            self.env_tree.insert("", "end",
                                 values=(i18n.localize_text(c.name), label,
                                         i18n.localize_text(c.detail)), tags=(c.status,))
            if c.key in self.env_labels:
                dot, val = self.env_labels[c.key]
                dot.configure(fg=color)
                val.configure(text=label, fg=color)

    def _refresh_selection_buttons(self):
        """按当前选中的 finding 刷新「修复此项 / 排除此项」按钮。"""
        f = getattr(self, "selected_finding", None)
        busy = bool(getattr(self, "busy", False))
        handled = (f is None) or (f.status in ("已处理", "Resolved"))
        can_fix = bool(f is not None and f.fixable and not f.excluded and not handled and not busy)
        can_excl = bool(f is not None and f.fixable and not handled and not busy)
        self.fix_one_btn.state(["!disabled"] if can_fix else ["disabled"])
        try:
            self.exclude_btn.configure(text=i18n.t("unexclude_btn" if (f is not None and f.excluded)
                                                   else "exclude_btn"))
        except Exception:
            pass
        self.exclude_btn.state(["!disabled"] if can_excl else ["disabled"])

    def on_exclude_selected(self):
        """把当前 finding 排除出一键修复（再点一次可取消）。"""
        f = getattr(self, "selected_finding", None)
        if not f or not self.result or not f.fixable:
            return
        from . import exclusions

        try:
            if f.excluded:
                exclusions.remove(f.id)
                f.excluded = False
                self.logger.info(f"已取消排除：{f.title}")
            else:
                exclusions.add(f.id, f.title)
                f.excluded = True
                self.logger.info(f"已排除（不参与一键修复）：{f.title}")
        except Exception as exc:
            messagebox.showerror("排除失败", f"无法保存排除清单：{exc}")
            return

        # 更新问题列表里的状态列
        try:
            if self.tree.exists(f.id):
                self.tree.item(f.id, values=(i18n.severity(f.severity), i18n.category(f.category),
                                             i18n.localize_text(f.title),
                                             i18n.t("status_excluded") if f.excluded
                                             else i18n.status_label(f.status)))
        except Exception:
            pass
        # 重新计算「一键修复」按钮可用状态 / 当前选中项按钮
        self._set_busy(False)
        self._refresh_selection_buttons()

    # ------------------------------------------------------------------ 修复
    def on_fix_all(self):
        if not self.result or not self.result.fixable:
            messagebox.showinfo("无需修复", "没有可自动修复的问题。")
            return
        if not is_admin():
            if messagebox.askyesno("需要管理员权限", "修复需要管理员权限，是否立即提权重启？"):
                self.on_elevate()
            return
        n = len(self.result.fixable)
        excluded_n = len(getattr(self.result, "excluded_findings", []) or [])
        excluded_line = f"（另有 {excluded_n} 个已排除项不会处理）\n" if excluded_n else ""
        if not messagebox.askyesno(
                "确认修复",
                f"即将自动处置 {n} 个问题：{excluded_line}\n"
                "• 终止恶意进程\n• 删除恶意计划任务与启动项\n"
                "• 隔离恶意文件（不直接删除，可在隔离区找回）\n"
                "• 清除 Defender 排除项与策略篡改\n• 恢复 UAC 安全提示\n"
                "• 修复登录劫持（Winlogon / AppInit / IFEO / BootExecute）\n"
                "• 清除孤儿服务项与安装痕迹\n\n"
                "执行顺序会**先保住系统完整性**（基线恢复 → 持久化清理 → 服务/驱动 → 文件），\n"
                "绝不对内核组件做破坏性操作。所有注册表改动会先备份。\n\n"
                "若某项被内核占用无法在运行期删除，工具会登记为「开机前删除」并明确提示你重启。\n\n"
                "是否继续？"):
            return
        self._run_fix(self.result.fixable)

    def on_fix_selected(self):
        f = self.selected_finding
        if not f or not self.result or f.excluded:
            return
        if not is_admin():
            if messagebox.askyesno("需要管理员权限", "修复需要管理员权限，是否立即提权重启？"):
                self.on_elevate()
            return
        self._run_fix([f])

    def _run_fix(self, findings):
        self._set_busy(True)
        self.status_var.set(i18n.t("fix_running"))
        self.progress["value"] = 5
        self.nb.select(self.tab_log)

        def worker():
            try:
                fixer = Fixer(self.logger)
                outcomes = fixer.fix(findings, progress=lambda m: self.queue.put(("status", m)))
                # 记录"需要重启"与已登记的开机删除项，供完成提示使用
                self._last_reboot_required = bool(getattr(fixer, "reboot_required", False))
                self._last_boot_deletes = list(getattr(fixer, "pending_boot_deletes", []) or [])
                self.queue.put(("fix_done", outcomes))
            except Exception as exc:
                self.queue.put(("error", f"修复失败：{exc}"))

        threading.Thread(target=worker, daemon=True).start()

    def _on_fix_done(self, outcomes):
        self.fix_outcomes = outcomes
        ok = sum(1 for o in outcomes if o.ok)
        failed = len(outcomes) - ok
        self.status_var.set(i18n.t("fix_done", ok=ok, failed=failed))
        reboot = bool(getattr(self, "_last_reboot_required", False))
        boot_files = list(getattr(self, "_last_boot_deletes", []) or [])

        summary = "\n".join(f"{'✅' if o.ok else '❌'} {o.title}" for o in outcomes[:10])
        if len(outcomes) > 10:
            summary += "\n……"

        if reboot:
            files = "\n".join("  · " + f for f in boot_files[:6]) if boot_files else "  · （见运行日志）"
            messagebox.showwarning(
                "修复完成，但必须重启",
                f"成功 {ok} 项，失败 {failed} 项。\n\n"
                "────────────────────────\n"
                "以下项目**无法在运行期间彻底清除**：\n"
                f"{files}\n\n"
                "原因：这些文件正被内核加载或占用，Windows 会拒绝对其删除/写入。\n"
                "强行处理会破坏内核完整性，导致蓝屏或系统无法启动，所以本工具没有硬删。\n\n"
                "已做的处理：已登记到 Windows 的「开机前删除」队列"
                "（PendingFileRenameOperations），系统会在下次启动、加载内核驱动之前自动删除它们。\n\n"
                "你需要做三步：\n"
                "  1. 保存好手头工作，正常重启电脑；\n"
                "  2. 重启后**不要**手动运行原软件；\n"
                "  3. 重新打开本工具点「开始安全检查」复检，确认该项已消失。\n\n"
                "如果重启后仍然存在，通常意味着该组件还有守护进程会重建它；"
                "请把「问题列表」里的条目截图反馈，按报告里的路径逐项排查。")
        else:
            messagebox.showinfo(
                "修复完成",
                f"成功 {ok} 项，失败 {failed} 项。\n\n{summary}"
                "\n\n接下来会自动复检，确认效果。")
        self.root.after(600, lambda: self.start_scan())

    def on_provision(self):
        if self.busy:
            return
        self._set_busy(True)
        self.status_var.set(i18n.t("env_fixing"))

        def worker():
            from .envguard import provision, inspect_environment

            try:
                provision(self.logger, progress=lambda m: self.queue.put(("status", m)))
                checks = inspect_environment(self.logger)
                self.queue.put(("env_done", checks))
                self.queue.put(("status", "运行环境已检查"))
            except Exception as exc:
                self.queue.put(("error", f"环境补齐失败：{exc}"))

        threading.Thread(target=worker, daemon=True).start()

    def on_elevate(self):
        if is_admin():
            return
        self.logger.info("请求管理员权限……")
        if elevate(list(self.root_argv())):
            self.root.after(300, self.root.destroy)
        else:
            messagebox.showwarning("提权被取消", "未获得管理员权限，仍可执行只读体检。")

    def root_argv(self):
        import sys

        return sys.argv[1:]

    # ------------------------------------------------------------------ 其它
    def on_export(self):
        if not self.result:
            messagebox.showinfo("请先体检", "还没有可导出的检查结果。")
            return
        paths = save_reports(self.result, self.fix_outcomes)
        self.logger.ok(f"报告已导出：{paths['markdown']}")
        if messagebox.askyesno("报告已导出", f"已保存到：\n{paths['markdown']}\n\n是否打开 HTML 报告？"):
            try:
                os.startfile(paths["html"])
            except Exception:
                open_folder(report_dir())

    # ------------------------------------------------------------------ 联络与反馈
    def open_support(self):
        # 单例：已经开着就把它提到前面，绝不新建第二个（两个窗口互抢 grab 会直接卡死）
        existing = getattr(self, "_support_win", None)
        if existing is not None:
            try:
                if existing.winfo_exists():
                    existing.deiconify()
                    existing.lift()
                    existing.focus_force()
                    return existing
            except Exception:
                pass
        win = tk.Toplevel(self.root)
        self._support_win = win
        try:
            win.bind("<Destroy>", lambda _e: setattr(self, "_support_win", None))
        except Exception:
            pass
        win.title(i18n.t("support_title"))
        win.configure(bg=PANEL, highlightthickness=1, highlightbackground=BORDER)
        win.transient(self.root)
        win.resizable(False, False)
        try:
            win.overrideredirect(True)
        except Exception:
            pass
        w, h = 620, 400
        x = self.root.winfo_rootx() + max(0, (self.root.winfo_width() - w) // 2)
        y = self.root.winfo_rooty() + max(0, (self.root.winfo_height() - h) // 2)
        try:
            sw, sh = win.winfo_screenwidth(), win.winfo_screenheight()
            x = max(0, min(x, sw - w - 8))
            y = max(0, min(y, sh - h - 48))
        except Exception:
            pass
        win.geometry(f"{w}x{h}+{x}+{y}")

        head = tk.Frame(win, bg=PANEL)
        head.pack(fill="x", padx=22, pady=(16, 4))

        drag = {"x": 0, "y": 0}

        def _press(e):
            drag["x"], drag["y"] = e.x, e.y

        def _move(e):
            win.geometry(f"+{win.winfo_pointerx() - drag['x']}+{win.winfo_pointery() - drag['y']}")

        head.bind("<Button-1>", _press)
        head.bind("<B1-Motion>", _move)
        tk.Label(head, text=i18n.t("support_title_short"), bg=PANEL, fg=TEXT,
                 font=("Microsoft YaHei UI", 17, "bold")).pack(side="left")
        tk.Button(head, text="✕", command=win.destroy, bg=PANEL, fg=MUTED, bd=0,
                  activebackground=PANEL, activeforeground=TEXT,
                  font=("Segoe UI", 11), cursor="hand2").pack(side="right")

        tk.Label(win, text=f"{i18n.t('support_author')}: {support.AUTHOR}", bg=PANEL, fg="#D4E2F4",
                 font=("Microsoft YaHei UI", 11, "bold")).pack(anchor="w", padx=22)
        tk.Label(win, text=support.intro(), bg=PANEL, fg=MUTED,
                 font=("Microsoft YaHei UI", 9), justify="left", wraplength=w - 60,
                 anchor="w").pack(fill="x", padx=22, pady=(4, 12))

        contact = tk.Frame(win, bg=PANEL2, highlightthickness=1, highlightbackground=BORDER)
        contact.pack(fill="x", padx=22, pady=4)
        for label, value in support.contacts():
            row = tk.Frame(contact, bg=PANEL2)
            row.pack(fill="x", padx=12, pady=5)
            tk.Label(row, text=label, bg=PANEL2, fg=MUTED, width=10,
                     font=("Microsoft YaHei UI", 9), anchor="w").pack(side="left")
            val = tk.Label(row, text=value, bg=PANEL2, fg="#C8D6E6",
                           font=("Consolas", 10), anchor="w", cursor="hand2")
            val.pack(side="left")
            if value.startswith("github.com"):
                val.bind("<Button-1>", lambda _e, v=value: self._open_url("https://" + v))
            elif "@" in value:
                def _copy_email(_e, v=value, lbl=val):
                    try:
                        self.root.clipboard_clear()
                        self.root.clipboard_append(v)
                        old = lbl.cget("text")
                        lbl.configure(text=i18n.t("support_copied"))
                        win.after(1200, lambda: lbl.configure(text=old) if lbl.winfo_exists() else None)
                    except Exception:
                        pass
                val.bind("<Button-1>", _copy_email)

        tk.Label(win, text=i18n.t("support_hint"), bg=PANEL, fg=MUTED,
                 font=("Microsoft YaHei UI", 9), justify="left", anchor="w").pack(
            fill="x", padx=22, pady=(10, 0))

        foot = (f"SFguard  v{APP_VERSION} · Author {support.AUTHOR}" if i18n.is_en()
                else f"{APP_TITLE}  v{APP_VERSION} · 作者 {support.AUTHOR}")
        tk.Label(win, text=foot, bg=PANEL, fg="#56606f",
                 font=("Microsoft YaHei UI", 8)).pack(side="bottom", pady=10)

        i18n.translate_widgets(win)
        win.bind("<Escape>", lambda _e: win.destroy())

        # 关键：先把窗口显示出来，再抢输入。
        # 无边框窗口在 Windows 上拿不到正常激活，若先 grab_set 就会吞掉全部输入却不响应，
        # 表现为整个软件卡死。这里按「显示 → 置顶 → 抢焦点 → 再 grab」的顺序做，并且 grab 失败不致命。
        try:
            win.update_idletasks()
            win.deiconify()
            win.lift()
            win.attributes("-topmost", True)

            def _unpin():
                try:
                    if win.winfo_exists():
                        win.attributes("-topmost", False)
                except Exception:
                    pass

            win.after(400, _unpin)
            win.focus_force()
            win.update_idletasks()
            if win.winfo_viewable():
                win.grab_set()
        except Exception:
            pass
        return win

    @staticmethod
    def _open_url(url: str):
        try:
            import webbrowser

            webbrowser.open(url)
        except Exception:
            pass

    def on_open_quarantine(self):
        open_folder(quarantine_dir())

    # ------------------------------------------------------------------ 保险库
    def _refresh_vault(self):
        try:
            from .vault import Vault, is_sensitive, is_tax, kind_label

            v = Vault(self.logger)
            entries = v.entries(masked=True)
            self.vault_tree.delete(*self.vault_tree.get_children())
            try:
                self.vault_tree.tag_configure("tax", foreground=OK)
                self.vault_tree.tag_configure("sensitive", foreground=CRIT)
            except Exception:
                pass
            for e in entries:
                kind = e.get("kind", "")
                mark = ""
                tag = ()
                if is_tax(kind):
                    mark = i18n.t("vault_protected")
                    tag = ("tax",)
                elif is_sensitive(kind):
                    mark = "🔒"
                    tag = ("sensitive",)
                self.vault_tree.insert("", "end", iid=e["id"],
                                       values=(e.get("label", ""),
                                               f"{kind_label(kind)} {mark}".strip(),
                                               e.get("value", ""), e.get("added", "")),
                                       tags=tag)
            state = i18n.t("vault_state_on") if v.exists() else i18n.t("vault_state_off")
            self.vault_status.set(
                i18n.t("vault_status", n=len(entries), state=state, path=v.path))
            # 财税凭证保护概览 + 最近一次扫盘命中
            prot = v.protection_summary()
            extra = i18n.t("vault_tax_note", tax=prot["tax"], total=prot["sensitive"])
            scan_note = getattr(self, "_vault_scan_note", "")
            if scan_note:
                extra += "　｜　" + scan_note
            self.vault_status.set(self.vault_status.get() + "\n" + extra)
        except Exception as exc:
            self.vault_status.set(f"保险库读取失败：{exc}")

    def _ask_vault_kind(self):
        """弹窗选择密钥类型（不新增导航，只在添加时询问）。"""
        win = tk.Toplevel(self.root)
        win.title(i18n.t("vault_pick_title"))
        win.configure(bg=PANEL)
        win.resizable(False, False)
        tk.Label(win, text=i18n.t("vault_pick_prompt"), bg=PANEL, fg=TEXT,
                 font=("Microsoft YaHei UI", 10, "bold")).pack(anchor="w", padx=18, pady=(16, 6))
        tk.Label(win, text=i18n.t("vault_pick_hint"),
                 bg=PANEL, fg=MUTED, font=("Microsoft YaHei UI", 8),
                 wraplength=420, justify="left").pack(anchor="w", padx=18, pady=(0, 10))
        choice = {"v": None}
        options = [
            (i18n.t("vault_pick_auto"), "auto"),
            (i18n.t("vault_pick_taxid"), "tax_id"),
            (i18n.t("vault_pick_taxcert"), "tax_cert"),
            (i18n.t("vault_pick_text"), "text"),
        ]
        for text, key in options:
            def pick(k=key):
                choice["v"] = k
                win.destroy()
            ttk.Button(win, text=text, command=pick).pack(fill="x", padx=18, pady=3)
        ttk.Button(win, text=i18n.t("vault_cancel"),
                   command=win.destroy).pack(fill="x", padx=18, pady=(10, 16))
        win.transient(self.root)
        win.grab_set()
        win.focus_set()
        self.root.wait_window(win)
        return choice["v"]

    def on_vault_add(self):
        from tkinter import simpledialog

        kind = self._ask_vault_kind()
        if not kind:
            return
        if kind in ("tax_id", "tax_cert"):
            prompt = i18n.t("vault_add_prompt_tax")
        else:
            prompt = i18n.t("vault_add_prompt_key")
        value = simpledialog.askstring(
            i18n.t("btn_vault_add").replace("＋ ", ""),
            prompt + "\n" + i18n.t("vault_add_local"),
            parent=self.root)
        if not value:
            return
        label = simpledialog.askstring(i18n.t("vault_name_title"),
                                       i18n.t("vault_name_prompt"),
                                       parent=self.root) or ""
        try:
            from .vault import Vault

            hint = "" if kind == "auto" else kind
            ok, msg = Vault(self.logger).add(value, label=label, source="手动添加",
                                             kind_hint=hint)
            if ok and kind in ("tax_id", "tax_cert"):
                msg += i18n.t("vault_tax_added")
            self._refresh_vault()
            (messagebox.showinfo if ok else messagebox.showwarning)("保险库", msg)
        except Exception as exc:
            messagebox.showerror("保险库", f"添加失败：{exc}")

    def on_vault_remove(self):
        sel = self.vault_tree.selection()
        if not sel:
            messagebox.showinfo("保险库", "请先在列表中选中一条。")
            return
        if not messagebox.askyesno("确认", "确定从保险库移除选中条目？"):
            return
        try:
            from .vault import Vault

            ok, msg = Vault(self.logger).remove(sel[0])
            self._refresh_vault()
            (messagebox.showinfo if ok else messagebox.showwarning)("保险库", msg)
        except Exception as exc:
            messagebox.showerror("保险库", f"移除失败：{exc}")

    def on_vault_check(self):
        from .vault import Vault, mask

        try:
            v = Vault(self.logger)
            if not v.exists() or not v.entries():
                messagebox.showinfo("保险库", "保险库为空，先添加密钥。")
                return
            from .util import ps_json

            data = ps_json("Get-CimInstance Win32_Process | "
                           "Select-Object ProcessId,Name,ExecutablePath,CommandLine | "
                           "ConvertTo-Json -Compress", timeout=90)
            if isinstance(data, dict):
                data = [data]
            expected = v.expected_dirs(data or [])
            home = os.path.expanduser("~")
            roots = [(os.path.join(home, "Downloads"), 3),
                     (os.path.join(home, "Desktop"), 2),
                     (os.path.join(home, "Documents"), 3),
                     (os.environ.get("TEMP", ""), 2),
                     (os.environ.get("APPDATA", ""), 2)]
            hits = v.scan_plaintext([r for r in roots if r[0]], expected)
            if not hits:
                messagebox.showinfo("泄露检查", "未在常见目录发现保险库密钥的明文副本。")
                return
            text = "\n".join(f"{h['path']}\n    命中：{h['masked']}" for h in hits[:10])
            messagebox.showwarning(
                "发现明文密钥",
                f"在 {len(hits)} 个文件中发现保险库密钥原文（不会自动删除）：\n\n{text}\n\n"
                f"请人工确认后移入保险库或加密保存。")
        except Exception as exc:
            messagebox.showerror("泄露检查", f"检查失败：{exc}")

    def on_vault_open(self):
        from .vault import vault_dir

        try:
            os.makedirs(vault_dir(), exist_ok=True)
        except Exception:
            pass
        open_folder(vault_dir())

    # ------------------------------------------------------------------ 语言
    def _localize_ui(self):
        if not i18n.is_en():
            return
        try:
            i18n.translate_widgets(self.root)
            i18n.translate_tabs(self.nb)
            for tree, cols in ((self.tree, ("sev", "cat", "title", "status")),
                               (self.env_tree, ("name", "state", "detail")),
                               (self.vault_tree, ("label", "kind", "value", "added"))):
                for col in cols:
                    head = tree.heading(col, "text")
                    mapped = i18n.UI_MAP.get(head)
                    if mapped:
                        tree.heading(col, text=mapped)
            self.support_bar.configure(bg=PANEL2)
        except Exception:
            pass

    def switch_language(self):
        code = "en" if i18n.lang() == "zh" else "zh"
        i18n.set_lang(code, persist=False)
        self._rebuild_ui()

    def _rebuild_ui(self):
        """切换语言后重建界面，保留最近一次体检结果与日志。"""
        result = self.result
        log_lines = list(self.logger.lines[-400:])
        env_checks = list(getattr(self, "env_checks", []) or [])
        for child in self.root.winfo_children():
            child.destroy()
        self._build_style()
        self._build_ui()
        self._localize_ui()
        self.log_text.delete("1.0", "end")
        if log_lines:
            self.log_text.insert("end", "\n".join(log_lines) + "\n")
            self.log_text.see("end")
        self._refresh_vault()
        if result is not None:
            # 先用旧结果填满界面，再按新语言重跑一次体检：
            # 扫描项的标题/详情是生成时定语言的，不重跑就会一直显示切换前的语言。
            self._on_scan_done(result)
            self.root.after(350, lambda: self.start_scan(quick=True))
        else:
            self._set_overview_welcome()
            self._apply_env(env_checks) if env_checks else None
            self.status_var.set(i18n.t("ready"))
        self._refresh_admin_badge()

    def on_close(self):
        if self.busy and not messagebox.askyesno("正在运行", "任务尚未完成，确定退出？"):
            return
        self.root.destroy()


def run_gui():
    hide_console()
    # 每次启动默认中文；SFGUARD_LANG 仅供测试覆盖
    forced = os.environ.get("SFGUARD_LANG")
    i18n.set_lang(forced if forced in i18n.SUPPORTED else i18n.DEFAULT, persist=False)
    root = tk.Tk()
    try:
        root.tk.call("tk", "scaling", 1.25)
    except Exception:
        pass
    i18n.install_messagebox_localization()
    App(root)
    root.mainloop()
