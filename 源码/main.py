"""SFguard 入口：GUI / 命令行 / 自检."""

from __future__ import annotations

import argparse
import os
import sys
import tempfile
import time

from sfguard import APP_TITLE, APP_VERSION


def parse_args(argv=None):
    p = argparse.ArgumentParser(
        prog="SFguard",
        description=f"{APP_TITLE} v{APP_VERSION}",
        add_help=True,
    )
    p.add_argument("--scan", action="store_true", help="命令行体检（不启动界面）")
    p.add_argument("--fix", action="store_true", help="体检并自动修复（需要管理员权限）")
    p.add_argument("--quick", action="store_true", help="快速体检（跳过部分网络/文件检查）")
    p.add_argument("--json", metavar="PATH", help="把结果写入指定 JSON 文件")
    p.add_argument("--report", metavar="DIR", help="导出 Markdown/HTML/JSON 报告到指定目录")
    p.add_argument("--elevate", action="store_true", help="以管理员身份重新启动")
    p.add_argument("--selftest", action="store_true", help="运行内置自检")
    p.add_argument("--no-gui", action="store_true", help="不启动图形界面")
    p.add_argument("--version", action="store_true", help="显示版本")
    # 密钥保险库 / 端口
    p.add_argument("--vault-add", metavar="VALUE", help="把钱包地址/私钥/助记词加入本地保险库")
    p.add_argument("--vault-label", metavar="NAME", default="", help="配合 --vault-add 使用的备注名")
    p.add_argument("--vault-list", action="store_true", help="列出保险库条目（掩码显示）")
    p.add_argument("--vault-remove", metavar="ID", help="按 ID 前缀或掩码移除保险库条目")
    p.add_argument("--vault-check", action="store_true", help="检查保险库密钥是否出现在明文文件中")
    p.add_argument("--ports", action="store_true", help="查看当前挖矿端口连接与外网暴露面")
    return p.parse_args(argv)


def _banner():
    print("=" * 68)
    print(f"  {APP_TITLE}  v{APP_VERSION}")
    print("=" * 68)


def cmd_scan(args) -> int:
    from sfguard import report
    from sfguard.scanner import SEVERITY_LABEL, Scanner
    from sfguard.util import Logger, is_admin, report_dir

    _banner()
    print(f"  管理员权限：{'是' if is_admin() else '否（仅可体检，修复需提权）'}")
    print("-" * 68)
    logger = Logger(echo=True)
    scanner = Scanner(logger)
    result = scanner.run(quick=args.quick)

    print("-" * 68)
    print(f"  安全评分：{result.score}/100（{result.level}）")
    print(f"  严重 {result.summary['critical']} · 高危 {result.summary['high']} · "
          f"中危 {result.summary['medium']} · 低危 {result.summary['low']} · 提示 {result.summary['info']}")
    print("-" * 68)
    if result.findings:
        for f in result.findings:
            print(f"  [{SEVERITY_LABEL.get(f.severity, f.severity)}] ({f.category}) {f.title}")
            print(f"        {f.detail[:150]}")
            if f.evidence:
                first = f.evidence.splitlines()[0]
                print(f"        {first[:150]}")
    else:
        print("  ✅ 未发现异常。")

    paths = {}
    if args.report or args.json:
        if args.report:
            os.makedirs(args.report, exist_ok=True)
            stamp = time.strftime("%Y%m%d-%H%M%S")
            base = os.path.join(args.report, f"安全检查报告_{stamp}")
            with open(base + ".md", "w", encoding="utf-8") as f:
                f.write(report.build_markdown(result))
            with open(base + ".html", "w", encoding="utf-8") as f:
                f.write(report.build_html(result))
            with open(base + ".json", "w", encoding="utf-8") as f:
                import json

                json.dump(report.build_json(result), f, ensure_ascii=False, indent=2)
            paths.update({"md": base + ".md", "html": base + ".html", "json": base + ".json"})
        if args.json:
            import json

            with open(args.json, "w", encoding="utf-8") as f:
                json.dump(report.build_json(result), f, ensure_ascii=False, indent=2)
            paths["json"] = args.json
        for k, v in paths.items():
            print(f"  报告（{k}）：{v}")
    if result.findings:
        print(f"\n  提示：使用 --fix 自动处置，或在图形界面中点击「一键修复」。")
    return 0 if result.score >= 80 else 2


def cmd_fix(args) -> int:
    from sfguard.fixer import Fixer
    from sfguard.report import build_markdown, save_reports
    from sfguard.scanner import SEVERITY_LABEL, Scanner
    from sfguard.util import Logger, is_admin, elevate

    _banner()
    if not is_admin():
        print("  ✗ 修复需要管理员权限，正在请求提权……")
        if elevate(list(sys.argv[1:])):
            return 0
        print("  ✗ 未获得管理员权限，已退出。")
        return 1

    logger = Logger(echo=True)
    print("  [1/3] 体检中……")
    result = Scanner(logger).run(quick=args.quick)
    targets = result.fixable
    if not targets:
        print("  ✓ 没有需要修复的问题。")
        save_reports(result)
        return 0
    print(f"  [2/3] 开始修复 {len(targets)} 项……")
    fixer = Fixer(logger)
    outcomes = fixer.fix(targets)
    ok = sum(1 for o in outcomes if o.ok)
    print(f"  [3/3] 修复完成：成功 {ok} / {len(outcomes)}，复检中……")
    if getattr(fixer, "reboot_required", False):
        print("  ⚠ 有项目被内核占用，无法在运行期彻底删除，已登记为「开机前删除」：")
        for p in (getattr(fixer, "pending_boot_deletes", None) or []):
            print(f"      - {p}")
        print("    原因：这些文件正被内核加载/占用，硬删会破坏内核完整性。")
        print("    请正常重启电脑，系统会在加载内核前自动清除；重启后复检即可确认。")
    after = Scanner(logger).run(quick=True)
    print(f"  复检评分：{after.score}/100（{after.level}），剩余问题 {len(after.findings)} 项")
    paths = save_reports(after, outcomes)
    print(f"  报告：{paths['markdown']}")
    return 0 if after.score >= 80 else 2


def cmd_vault(args) -> int:
    from sfguard.util import Logger, ps_json
    from sfguard.vault import Vault, mask

    _banner()
    logger = Logger(echo=True)
    v = Vault(logger)

    if args.vault_add:
        ok, msg = v.add(args.vault_add, label=args.vault_label, source="CLI")
        print(("✅ " if ok else "⚠️  ") + msg)
        return 0 if ok else 2

    if args.vault_remove:
        ok, msg = v.remove(args.vault_remove)
        print(("✅ " if ok else "⚠️  ") + msg)
        return 0 if ok else 2

    if args.vault_list:
        entries = v.entries()
        print(f"  保险库路径：{v.path}")
        print(f"  条目数：{len(entries)}")
        if not entries:
            print("  （空）")
        for e in entries:
            print(f"  {e['id']}  {e.get('label','')}  {mask(e.get('value','')):<20}  "
                  f"{e.get('kind','')}  {e.get('added','')}")
        return 0

    if args.vault_check:
        entries = v.entries()
        if not entries:
            print("  保险库为空，先用 --vault-add 添加。")
            return 0
        data = ps_json("Get-CimInstance Win32_Process | Select-Object ProcessId,Name,"
                       "ExecutablePath,CommandLine | ConvertTo-Json -Compress", timeout=90)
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
        print(f"  明文泄露检查：{'发现 %d 处' % len(hits) if hits else '未发现'}")
        if expected:
            print(f"  已排除的正常使用目录：{len(expected)} 个（正在运行的矿工目录）")
        for h in hits[:20]:
            print(f"  - {h['path']}  ({h['masked']})")
        return 0

    return 1


def cmd_ports(args) -> int:
    from sfguard import netwatch
    from sfguard.util import Logger, ps_json

    _banner()
    logger = Logger(echo=False)
    data = ps_json("Get-CimInstance Win32_Process | Select-Object ProcessId,Name,"
                   "ExecutablePath,CommandLine | ConvertTo-Json -Compress", timeout=90)
    if isinstance(data, dict):
        data = [data]
    snap = netwatch.collect(data or [], logger)
    hits = netwatch.mining_hits(snap)
    exp = netwatch.exposure(snap, logger)

    print("  【当前连接 / 监听】")
    if not hits:
        print("    未发现挖矿端口连接。")
    for h in hits:
        info = h.get("match_rport") or h.get("match_lport") or ("未知", "low")
        arrow = "监听" if h.get("direction") == "listen" else "→"
        port = h.get("rport") if h.get("direction") != "listen" else h.get("lport")
        print(f"    {arrow} {h.get('remote') or h.get('local')}  :{port}  [{info[0]}]  "
              f"PID {h.get('pid')} {h.get('process')}")

    print("\n  【矿池域名（DNS 缓存）】")
    domains = netwatch.dns_pool_hits(logger)
    print("    " + ("\n    ".join(domains) if domains else "未发现"))

    print("\n  【外网暴露】")
    print(f"    风险等级：{exp['risk']}")
    for n in exp["notes"]:
        print(f"    - {n}")
    if exp["exposed"]:
        for e in exp["exposed"]:
            print(f"    - 入站 {e['name']}:{e['port']} (PID {e['pid']})")

    hist = netwatch.history(logger, limit=20)
    print(f"\n  【历史连接记录】{len(hist)} 条")
    for r in hist[-10:]:
        print(f"    {r.get('time')}  {r.get('process')}  {r.get('remote')}:{r.get('port')}")
    return 0


def cmd_selftest(args) -> int:
    from sfguard import ioc
    from sfguard.report import build_html, build_json, build_markdown
    from sfguard.scanner import (
        Finding,
        ScanResult,
        _dangerous_exclusion,
        _first_exe,
        Scanner,
    )
    from sfguard.util import Logger, quarantine, sha256_file

    _banner()
    failures = []

    def check(name, cond, detail=""):
        print(f"  {'✅' if cond else '❌'} {name}" + (f"  ({detail})" if detail and not cond else ""))
        if not cond:
            failures.append(name)

    # 1. IoC 数据库
    bad = [h for h in ioc.KNOWN_HASHES if len(h) != 64 or any(c not in "0123456789abcdef" for c in h)]
    check("IoC 哈希格式", not bad, str(bad))

    # 2. 解析辅助函数
    check("解析启动命令行", _first_exe('"C:\\a b\\x.exe" -arg') .lower().endswith("x.exe"))
    check("危险排除项识别", _dangerous_exclusion("C:\\") and not _dangerous_exclusion("C:\\Tools\\ok"))

    s = Scanner(Logger(echo=False))
    xml = ("<Task><Triggers><TimeTrigger><Repetition><Interval>PT5M</Interval></Repetition>"
           "</TimeTrigger></Triggers><Actions><Exec><Command>C:\\Users\\a\\AppData\\Roaming\\"
           "Microsoft\\Windows\\Caches\\1C212048\\NtSvcF753.exe</Command></Exec></Actions></Task>")
    check("计划任务周期解析", s._xml_interval_minutes(xml) == 5)
    check("计划任务 IoC 命中", bool(s._task_xml_hits(xml)))
    from sfguard import usbguard
    check("USB autorun 解析",
          usbguard.parse_autorun("[autorun]\nopen=setup.exe\nicon=x.ico").get("open") == "setup.exe")
    check("USB 双扩展名识别",
          usbguard._is_double_extension("report.pdf.exe") and not usbguard._is_double_extension("ok.exe"))
    check("USB 复合设备分组", bool(usbguard._find_composite_devices([
        {"cls": "Keyboard", "name": "USB Keyboard", "parent": "USB\\ROOT\\1"},
        {"cls": "DiskDrive", "name": "USB Mass Storage", "parent": "USB\\ROOT\\1"},
    ])))
    _usb_tmp = tempfile.mkdtemp(prefix="sfguard-usb-")
    os.makedirs(os.path.join(_usb_tmp, "sources", "$OEM$", "$$", "Setup", "Scripts"), exist_ok=True)
    with open(os.path.join(_usb_tmp, "autorun.inf"), "w", encoding="utf-8") as _f:
        _f.write("[autorun]\nopen=setup.exe\n")
    with open(os.path.join(_usb_tmp, "report.pdf.exe"), "wb") as _f:
        _f.write(b"MZ")
    _uf, _ = usbguard._scan_volume({"letter": "X:"}, Logger(echo=False), root_override=_usb_tmp)
    _uids = {x["id"] for x in _uf}
    check("USB 目录扫描（模拟 U 盘）",
          any(i.startswith("usb-autorun") for i in _uids)
          and any(i.startswith("usb-double") for i in _uids)
          and any(i.startswith("usb-oem-") for i in _uids))

    # 2b. 排除项：不参与一键修复；清单可持久化
    _ex_f = Finding("ex-test", "medium", "防御", "排除测试", "test", fixable=True)
    _ex_r = ScanResult(); _ex_r.findings = [_ex_f]
    _ok1 = len(_ex_r.fixable) == 1
    _ex_f.excluded = True
    check("排除项不参与一键修复", _ok1 and len(_ex_r.fixable) == 0)

    from sfguard import exclusions as _exclusions
    _old_pd = os.environ.get("PROGRAMDATA"); _old_la = os.environ.get("LOCALAPPDATA")
    _ex_tmp = tempfile.mkdtemp(prefix="sfguard-excl-")
    try:
        os.environ["PROGRAMDATA"] = _ex_tmp
        os.environ["LOCALAPPDATA"] = _ex_tmp
        _exclusions.add("ex-test", "排除测试")
        _ok_add = "ex-test" in _exclusions.load_ids()
        _exclusions.remove("ex-test")
        _ok_del = "ex-test" not in _exclusions.load_ids()
        check("排除清单持久化", _ok_add and _ok_del)
    finally:
        if _old_pd is None: os.environ.pop("PROGRAMDATA", None)
        else: os.environ["PROGRAMDATA"] = _old_pd
        if _old_la is None: os.environ.pop("LOCALAPPDATA", None)
        else: os.environ["LOCALAPPDATA"] = _old_la

    # 2c. Armorsteal（假 OpenSpeedy）检测
    _arm_hashes = {
        "a47f66283993612a5df03fb41e980bf2509c2043f349ca7c1ae15684232ca0bb",
        "dd5d7548660e8b653cf6dee090d1a6cb3c15ba305da52df9b613aea7f49d3008",
        "c65f1c13f5848e7ba53511be0e42a14efcc0388ba600be475b73806388939d5c",
        "57db14e684079f7d597a7821749551dd8b21ad8c963bb1adf401d85e83241b39",
        "6103b299cd978a928574e95864065da915e28dd63642f142f816678275c283af",
        "aa8506ab87db1cc27f1bbfb4bbe2fa911bf7ccb22007435cd716a28ec1cca57c",
        "da3e6e6b8dff2745d3b0d6fcdd3fea42849a217cbdd2e1bb2aac1d024832db4e",
        "6a414969ba084237020d136a5cd96d1f9b0dd75dda674901275344cbfd765622",
        "d3f928a9841ba0fe79183535653de99eeb7cdb4b5adbfa5d0475d0c9e4d6c6c9",
        "caa5175adfdbc0be9a5642a6388d759d3d183cf960e0ad7567c89022f174a356",
    }
    check("Armorsteal 哈希已入库", all(h in ioc.KNOWN_HASHES for h in _arm_hashes))
    _arm_tmp = tempfile.mkdtemp(prefix="sfguard-arm-")
    os.makedirs(os.path.join(_arm_tmp, "SystemHealth", "Update"))
    with open(os.path.join(_arm_tmp, "SystemHealth", "Update", "SysMon.py"),
              "w", encoding="utf-8") as _af:
        _af.write("# test")
    _arm_sc = Scanner(Logger(echo=False))
    _old_sr = os.environ.get("SystemRoot")
    try:
        os.environ["SystemRoot"] = _arm_tmp
        _arm_sc._check_armorsteal()
    finally:
        if _old_sr is None:
            os.environ.pop("SystemRoot", None)
        else:
            os.environ["SystemRoot"] = _old_sr
    check("Armorsteal 落地目录检测",
          any(f.id == "armorsteal-dir" for f in _arm_sc.result.findings))
    check("Armorsteal 计划任务特征",
          "sysmon.py" in _arm_sc._task_xml_hits(
              "<Arguments>python.exe SysMon.py</Arguments>"))

    # 假站轮换后的新归档名（OpenSpeedy.v3.6.1an.zip）也走文件名兜底检测
    _arm_zip = os.path.join(_arm_tmp, "OpenSpeedy.v3.6.1an.zip")
    with open(_arm_zip, "wb") as _af:
        _af.write(b"PK-fake-armorsteal-archive")
    _arm_zip_sc = Scanner(Logger(echo=False))
    _arm_zip_sc._inspect_file(_arm_zip)
    check("Armorsteal 新归档名兜底",
          any(f.id.startswith("armorsteal-file-") for f in _arm_zip_sc.result.findings),
          str([f.title for f in _arm_zip_sc.result.findings])[:160])

    # 2d. 浏览器下载历史：只读临时 Chromium History；命中 openspeedy.app→delete.is，
    # QQ 邮箱下载与仅访问记录都不得误报。
    import shutil
    import sqlite3

    _dl_tmp = tempfile.mkdtemp(prefix="sfguard-dlhist-")
    _dl_old_local, _dl_old_app = os.environ.get("LOCALAPPDATA"), os.environ.get("APPDATA")
    try:
        _dl_profile = os.path.join(_dl_tmp, "Microsoft", "Edge", "User Data", "Default")
        os.makedirs(_dl_profile)
        _dl_db = os.path.join(_dl_profile, "History")
        _dl_con = sqlite3.connect(_dl_db)
        _dl_con.execute("CREATE TABLE downloads (id INTEGER PRIMARY KEY, current_path TEXT, "
                        "start_time INTEGER, tab_url TEXT)")
        _dl_con.execute("CREATE TABLE downloads_url_chains "
                        "(id INTEGER, chain_index INTEGER, url TEXT)")
        _dl_con.execute("CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT)")
        _dl_con.execute("INSERT INTO downloads VALUES (1, ?, ?, ?)",
                        (r"C:\Users\test\Downloads\OpenSpeedy.v3.6.1an.zip", 13400000000000000,
                         "https://openspeedy.app/zh/downloads.html"))
        _dl_con.execute("INSERT INTO downloads_url_chains VALUES (1, 0, ?)",
                        ("https://openspeedy.app/zh/downloads.html",))
        _dl_con.execute("INSERT INTO downloads_url_chains VALUES (1, 1, ?)",
                        ("https://delete.is/eh6mhtfnmx/OpenSpeedy.v3.6.1an.zip",))
        _dl_con.execute("INSERT INTO downloads VALUES (2, ?, ?, ?)",
                        (r"C:\Users\test\Downloads\OpenSpeedy.v3.5.1j(3).zip", 13400000000000000,
                         "https://wx.mail.qq.com/home/index"))
        _dl_con.execute("INSERT INTO downloads_url_chains VALUES (2, 0, ?)",
                        ("https://wx.mail.qq.com/attach/download?name=OpenSpeedy.v3.5.1j(3).zip",))
        _dl_con.execute("INSERT INTO urls VALUES (1, ?, ?)",
                        ("https://openspeedy.app/zh/downloads.html", "OpenSpeedy 下载"))
        _dl_con.commit()
        _dl_con.close()
        os.environ["LOCALAPPDATA"] = _dl_tmp
        os.environ["APPDATA"] = _dl_tmp

        from sfguard.downloadhistory import scan_armorsteal_downloads

        _dl_hits = scan_armorsteal_downloads(Logger(echo=False))
        _dl_hit_ok = (len(_dl_hits) == 1 and _dl_hits[0]["download_id"] == 1
                      and _dl_hits[0]["browser"] == "Microsoft Edge"
                      and any("openspeedy.app" in u for u in _dl_hits[0]["urls"])
                      and any("delete.is" in u for u in _dl_hits[0]["urls"]))
        check("浏览器下载历史命中假站", _dl_hit_ok, str(_dl_hits)[:200])
        _dl_sc = Scanner(Logger(echo=False))
        _dl_sc.check_download_history()
        _dl_finding_ok = any(f.id.startswith("browser-download-armorsteal-")
                             and f.severity == "high" and not f.fixable
                             for f in _dl_sc.result.findings)
        check("下载历史 finding 记录且不自动修复", _dl_finding_ok,
              str([f.title for f in _dl_sc.result.findings])[:180])
    finally:
        if _dl_old_local is None:
            os.environ.pop("LOCALAPPDATA", None)
        else:
            os.environ["LOCALAPPDATA"] = _dl_old_local
        if _dl_old_app is None:
            os.environ.pop("APPDATA", None)
        else:
            os.environ["APPDATA"] = _dl_old_app
        shutil.rmtree(_dl_tmp, ignore_errors=True)

    # 3. 隔离区（沙箱）
    tmp = tempfile.mkdtemp(prefix="sfguard-test-")
    victim = os.path.join(tmp, "NtSvcF753.exe")
    with open(victim, "wb") as f:
        f.write(b"MZ-fake-test-payload")
    digest = sha256_file(victim)
    ok, dest = quarantine(victim, "自检样本", Logger(echo=False))
    check("文件隔离", ok and not os.path.exists(victim) and os.path.exists(dest), dest)
    check("隔离哈希记录", bool(digest))

    # 4. 沙箱检出：把用户目录重定向到临时沙箱，验证文件层能否抓到木马目录结构
    sandbox = tempfile.mkdtemp(prefix="sfguard-sandbox-")
    keys = ("LOCALAPPDATA", "APPDATA", "PROGRAMDATA", "TEMP")
    saved = {k: os.environ.get(k) for k in keys}
    try:
        cache = os.path.join(sandbox, "Local", r"Microsoft\Windows\Caches\1C212048")
        os.makedirs(cache, exist_ok=True)
        payload = os.path.join(cache, "NtSvcF753.exe")
        with open(payload, "wb") as f:
            f.write(b"MZ" + b"\x00" * 4096)
        with open(os.path.join(cache, "config.src"), "wb") as f:
            f.write(b"\x01\x02test")
        with open(os.path.join(cache, ".o"), "w", encoding="utf-8") as f:
            f.write("Running")
        os.environ["LOCALAPPDATA"] = os.path.join(sandbox, "Local")
        os.environ["APPDATA"] = os.path.join(sandbox, "Roaming")
        os.environ["PROGRAMDATA"] = os.path.join(sandbox, "ProgramData")
        os.environ["TEMP"] = os.path.join(sandbox, "Temp")
        demo = Scanner(Logger(echo=False))
        demo.check_files()
        titles = [f.title for f in demo.result.findings]
        check("沙箱检出木马目录", any("1C212048" in t for t in titles), str(titles)[:200])
        check("沙箱检出可疑载荷", any("可疑文件" in t for t in titles), str(titles)[:200])
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    # 5. 修复动作冒烟测试（只做无害操作：结束自己起的临时进程、增删 HKCU 测试值）
    import subprocess

    from sfguard.fixer import Fixer
    from sfguard.util import Logger as _Logger

    dummy = subprocess.Popen(["cmd.exe", "/c", "ping -n 30 127.0.0.1 >nul"],
                             creationflags=0x08000000)
    fixer = Fixer(_Logger(echo=False))
    ok, msg = fixer.do_kill_process({"pid": dummy.pid})
    check("终止进程动作", ok, msg)

    import winreg

    test_key = r"Software\SFguardSelfTest"
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, test_key, 0, winreg.KEY_WRITE) as k:
        winreg.SetValueEx(k, "TestRun", 0, winreg.REG_SZ, "C:\\fake\\path.exe")
    ok, msg = fixer.do_delete_run_value({"hive": "HKCU", "sub": test_key,
                                         "name": "TestRun", "value": "C:\\fake\\path.exe"})
    try:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, test_key)
    except Exception:
        pass
    check("删除启动项动作", ok, msg)
    check("修复动作注册", all(hasattr(fixer, a) for a in (
        "do_clean_defender_policy", "do_restore_uac", "do_clean_hosts",
        "do_quarantine_path", "do_delete_task", "do_repair_defender",
        "do_reset_proxy", "do_disable_service")))

    # 5b. 哈希命中路径（把测试样本的哈希临时注入特征库）
    sample_dir = tempfile.mkdtemp(prefix="sfguard-hash-")
    sample = os.path.join(sample_dir, "NtSvcF753.exe")
    with open(sample, "wb") as f:
        f.write(b"MZ-simulated-known-bad")
    sample_hash = sha256_file(sample) or ""
    ioc.KNOWN_HASHES[sample_hash] = ("NtSvcF753.exe", "自检注入的测试哈希")
    try:
        hs = Scanner(Logger(echo=False))
        hs._inspect_file(sample)
        check("哈希命中检出", any("已知恶意样本" in f.title for f in hs.result.findings),
              str([f.title for f in hs.result.findings])[:150])
    finally:
        ioc.KNOWN_HASHES.pop(sample_hash, None)

    # 5c. 密钥识别 / 保险库 / 挖矿端口
    from sfguard import netwatch
    from sfguard.vault import Vault, classify, mask

    KEY = "qzoTestNxy" + "X" * 40  # 自检用假地址，避免把真实钱包写进源码
    kind, norm, note = classify(KEY)
    check("Quantus 地址识别", kind == "qtc_address", f"{kind} / {note}")
    check("非法密钥拒绝", classify("hello world")[0] == "")
    masked = mask(KEY)
    check("掩码不泄露全文", KEY[:6] in masked and KEY[-4:] in masked and KEY[8:16] not in masked)

    vdir = tempfile.mkdtemp(prefix="sfguard-vault-")
    v = Vault(Logger(echo=False))
    v.path = os.path.join(vdir, "vault.dat")
    ok, msg = v.add(KEY, label="自检")
    check("保险库写入", ok and os.path.exists(v.path), msg)
    v2 = Vault(Logger(echo=False))
    v2.path = v.path
    entries = v2.entries()
    check("保险库读取", len(entries) == 1 and entries[0]["kind"] == "qtc_address", str(entries)[:120])
    check("保险库去重", v2.add(KEY)[0] is False)
    sample = os.path.join(vdir, "miner-config.bat")
    with open(sample, "w", encoding="utf-8") as f:
        f.write(f'peakminer -u "{KEY}.3080" -c quantus')
    check("保险库排除命中", v2.contains_file(sample))
    ok3, _ = v2.remove(entries[0]["id"])
    check("保险库删除", ok3 and not v2.entries())

    snap = {"connections": [{"pid": 1, "state": "ESTABLISHED", "rport": 7049,
                             "remote": "1.2.3.4:7049", "lport": 50000,
                             "local": "10.0.0.1:50000"}], "processes": {}}
    check("挖矿端口识别", any(h.get("rport") == 7049 for h in netwatch.mining_hits(snap)))

    from sfguard import support

    check("联络与反馈数据完整", bool(support.AUTHOR) and len(support.CONTACTS) == 3
          and all(label and value for label, value in support.CONTACTS))
    check("exFAT 卷识别", usbguard._is_exfat_volume({"fs": "exFAT"})
          and not usbguard._is_exfat_volume({"fs": "NTFS"}))

    # 6. 报告生成
    result = ScanResult()
    result.findings = [
        Finding("t1", "critical", "进程", "测试严重项", "用于自检的报告内容", "证据行", True, "kill_process"),
        Finding("t2", "info", "环境", "测试提示项", "提示信息"),
    ]
    result.env_checks = []
    result.summary = {"score": 70, "level": "危险", "critical": 1, "high": 0,
                      "medium": 0, "low": 0, "info": 1}
    result.stats = {"进程数": 1, "计划任务数": 1, "服务数": 1, "扫描文件数": 1,
                    "计算哈希文件数": 1, "耗时秒": 0.1}
    md = build_markdown(result)
    html_text = build_html(result)
    js = build_json(result)
    check("Markdown 报告", "系统安全检查报告" in md and "测试严重项" in md)
    check("HTML 报告", html_text.startswith("<!DOCTYPE html>") and "测试严重项" in html_text)
    check("JSON 报告", js["score"] == 70 and len(js["findings"]) == 2)

    # 7. 评分模型
    check("评分模型", ScanResult().score == 100)

    # 8. 依赖完整性
    try:
        import tkinter  # noqa: F401

        check("Tkinter 可用", True)
    except Exception as exc:
        check("Tkinter 可用", False, str(exc))

    print("-" * 68)
    # 清理自检产生的临时文件，避免污染后续正常体检
    import shutil as _shutil

    for name in ("tmp", "sandbox", "sample_dir", "vdir"):
        d = locals().get(name)
        if d:
            try:
                _shutil.rmtree(d, ignore_errors=True)
            except Exception:
                pass
    if failures:
        print(f"  自检失败 {len(failures)} 项：{', '.join(failures)}")
        return 1
    print("  自检全部通过。")
    return 0


def _init_stdio() -> None:
    """冻结成 exe 后控制台默认是本地代码页，强制 UTF-8 避免中文报错。"""
    for stream in (sys.stdout, sys.stderr):
        if stream is None:
            continue
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    if os.name == "nt":
        try:
            import ctypes

            ctypes.windll.kernel32.SetConsoleOutputCP(65001)
            ctypes.windll.kernel32.SetConsoleCP(65001)
        except Exception:
            pass


def main(argv=None) -> int:
    _init_stdio()
    args = parse_args(argv)
    if args.version:
        print(f"{APP_TITLE} v{APP_VERSION}")
        return 0
    if args.elevate:
        from sfguard.util import elevate

        return 0 if elevate([a for a in sys.argv[1:] if a != "--elevate"]) else 1
    if args.selftest:
        return cmd_selftest(args)
    if args.vault_add or args.vault_list or args.vault_remove or args.vault_check:
        return cmd_vault(args)
    if args.ports:
        return cmd_ports(args)
    if args.fix:
        return cmd_fix(args)
    if args.scan:
        return cmd_scan(args)
    if args.no_gui:
        return cmd_scan(args)
    try:
        from sfguard.gui import run_gui

        run_gui()
        return 0
    except Exception as exc:
        print(f"图形界面启动失败：{exc}", file=sys.stderr)
        print("已切换到命令行体检模式。", file=sys.stderr)
        return cmd_scan(args)


if __name__ == "__main__":
    sys.exit(main())
