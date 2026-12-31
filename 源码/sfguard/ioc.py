"""IoC 数据库：本次「假 DDU + 挖矿木马」事件的已知特征."""

# SHA-256：命中即判定为恶意（最后一条为包内干净安装器，仅用于识别投毒包）
KNOWN_HASHES = {
    "a4a4205051c05607d59024d4e4e22de284f89e7e0d7d46db442a903bbf24b3e9":
        ("ddu-18.1.6.0.zip", "假 DDU 投毒包（2026-11-25 在线版）"),
    "c8ffe43132b659d9ff659ccbf39819b2e8992417f496ddccb4ba5d2f52b75305":
        ("ddu-18.1.6.0.zip", "假 DDU 投毒包（2026-11-24 感染版）"),
    "52d0c6d4ea0de89c55bdee6a415a323ef05e424d961b375d0b5676ece0f399d0":
        ("SqlSetupBootstrapper.dll", "DLL 劫持入口（Trojan:Win64/DllHijack.AA!MTB）"),
    "c387abbd97577fc87df8d2dd3d58eb37019c9e98f004ab9be94e65dac4c82d1c":
        ("RuntimeBroker6A2D.exe", "SRBMiner 改造的挖矿内核"),
    "4bf8caf155f1acf3a9099fdf090385fd60bf9a22cd3505e225d7782a4658d212":
        ("RuntimeBroker6A2D.exe", "PeakMiner 改造的挖矿内核"),
    "45d54e54e0bfcae4f983a8c5db88d1e3fed1618b26d4461c76af8027c4ec4616":
        ("RuntimeBroker6A2D.exe", "lolMiner 改造的挖矿内核"),
    "fd0c1b6636f6fb1d16a3a802b4456e40a199efb34ad18ccd83a8890680a85370":
        ("NtSvcF753.exe", "本地 Stratum 代理（ProgramData 副本）"),
    "47ddb98eecc4bcaccc14ec1a992bbd2dd8932250b55e330e1399a22540a02757":
        ("NtSvcF753.exe", "本地 Stratum 代理（Roaming 副本）"),
    "737b66f34e33a991a6f983b5164d800f358376a10a43cd88175259a83b986556":
        ("ccv.exe", "木马组件 ccv.exe"),
    "0fbcaa65ada37326741259d2ebc96d52e61d38cd6c28823194f2ffb4bf906ebe":
        ("mzcv.exe", "木马组件 mzcv.exe"),
    "11bd2c9f9e2397c9a16e0990e4ed2cf0679498fe0fd418a3dfdac60b5c160ee5":
        ("WinRing0x64.sys", "内核漏洞驱动（提权/反检测）"),
}

# 包内干净文件（用于识别「假 DDU 包」而不误报）
PACKAGE_MEMBER_HASHES = {
    "f0b332ed4ff4f4dde04cf7463b6aba23d8cd3198bd763a627c5c196c2d775760": "ddu-18.1.6.0.exe",
}

# 已知投毒包内文件名（用于扫描下载目录）
SUSPICIOUS_FILE_NAMES = (
    "ddu-18.1.6.0.zip",
    "ddu-18.1.6.0.exe",
    "sqlsetupbootstrapper.dll",
    "ntsvcf753.exe",
    "runtimebroker6a2d.exe",
)

# 恶意进程名（大小写不敏感）
BAD_PROCESS_NAMES = {
    "ntsvcf753.exe",
    "runtimebroker6a2d.exe",
    "ccv.exe",
    "mzcv.exe",
}

# 唯一确信是伪装的进程名（System32 之外出现即可疑）
IMPERSONATED_NAMES = {
    "securityhealthhost.exe": "Windows 安全健康组件",
    "securityhealthsystray.exe": "Windows 安全中心托盘",
    "runtimebroker.exe": "Windows 运行时代理",
    "svchost.exe": "Windows 服务宿主",
    "taskhostw.exe": "Windows 任务宿主",
    "dllhost.exe": "COM 代理宿主",
    "sihost.exe": "Shell 基础结构宿主",
    "smartscreen.exe": "SmartScreen 筛选器",
    "wuauclt.exe": "Windows 更新客户端",
    "conhost.exe": "控制台窗口宿主",
    "lsass.exe": "本地安全认证",
    "csrss.exe": "客户端服务子系统",
    "winlogon.exe": "Windows 登录程序",
    "explorer.exe": "Windows 资源管理器",
}

# 挖矿程序常见进程名（可能是用户自己装的，也可能是伪装载荷）
MINER_PROCESS_NAMES = {
    "xmrig.exe", "srbminer-multi.exe", "lolminer.exe", "trex.exe", "t-rex.exe",
    "phoenixminer.exe", "teamredminer.exe", "nbminer.exe", "gminer.exe",
    "bminer.exe", "ethminer.exe", "nanominer.exe", "cpuminer.exe", "minerd.exe",
    "peakminer.exe", "rigel.exe", "onezerominer.exe", "kawpowminer.exe",
}

# 注册表 Run 值
BAD_RUN_VALUES = ("secidnwfz", "windowscachemanager")

RUN_KEYS = [
    (r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU"),
    (r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM"),
    (r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "HKLM"),
    (r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU"),
    (r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM"),
]

# 计划任务
BAD_TASK_NAMES = ("windows update health handler",)

# 目录特征
IOC_DIR_MARKERS = (
    r"\microsoft\windows\caches\1c212048",
    r"\microsoft\windows\caches\1a44a355",
)
CACHES_DIRS = (
    r"Microsoft\Windows\Caches",
)
ARTIFACT_FILES = (".o", ".p", ".src", "wsc.cmd", "wsc.ps1")

# 网络
BAD_PORTS = (61160, 42842)
BAD_DOMAINS = (
    "fast-dl.dx04-1997.workers.dev",
    "dx04-1997.workers.dev",
    "442.bot-ports.com",
    "bot-ports.com",
)

# 2026-12-04 二次投放使用的 ScreenConnect 中继 IP
BAD_IPS = ("198.23.185.44",)

# ScreenConnect 远程控制端口（伪装成 VC++ 运行库的客户端）
SCREENCONNECT_PORT = 8041

# 伪装目录名：正常 VC++ 2017 运行库不会自带 ScreenConnect 客户端
DISGUISED_RUNTIME_DIR = "Microsoft Visual C++ 2017"

# 已知后门服务名（把版本号当服务名）
BAD_SERVICE_NAMES = ("14.16.27012.6",)

# 已知安全、但确实会从用户目录/临时目录加载驱动或服务的软件（避免误报）
KNOWN_SAFE_SERVICES = {
    "hwinfo_216", "hwinfo_217", "hwinfo_220", "hwinfo_230",
    "hwinfo_240", "hwinfo_250", "hwinfo_260",
}

SCREENCONNECT_PROCESS_NAMES = {
    "screenconnect.clientservice.exe",
    "screenconnect.windowsclient.exe",
    "screenconnect.windowsfilemanager.exe",
    "screenconnect.windowsbackstageshell.exe",
}

SCREENCONNECT_PATH_MARKERS = (
    r"\microsoft visual c++ 2017\\",
    "screenconnect.clientservice.exe",
    "screenconnect.windowsclient.exe",
)

# 命令行特征
CMD_MARKERS = (
    "bot-ports.com",
    "screenconnect",
    "--algorithm pearlhash",
    "--pool 127.0.0.1:61160",
    "127.0.0.1:61160",
    "--api-port 42842",
    "pearlhash",
)

# 命令中出现的可疑路径片段
SUSPICIOUS_PATH_PATTERNS = (
    r"\microsoft visual c++ 2017\\",
    r"\microsoft\windows\caches\\",
    "content.ie5",
    r"\windows\temp\\",
    r"\appdata\local\temp\\",
)

# 用于识别「每 5 分钟拉起一次」的持久化
SHORT_INTERVAL_MINUTES = 15

# 已知矿池/矿工常用端口（仅在与可疑进程关联时提示）
MINER_PORTS = (3333, 4444, 5555, 7777, 9999, 14444, 45700, 45560, 3357, 3389)

DEFENDER_POLICY_KEYS = (
    r"SOFTWARE\Policies\Microsoft\Windows Defender",
    r"SOFTWARE\Microsoft\Windows Defender",
)

DEFENDER_EXCLUSION_POLICY = (
    r"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions",
    r"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths",
    r"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Processes",
    r"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Extensions",
    r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection",
    r"SOFTWARE\Microsoft\Windows Defender\Exclusions",
)

UAC_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
UAC_DEFAULTS = {
    "EnableLUA": 1,
    "ConsentPromptBehaviorAdmin": 5,
    "PromptOnSecureDesktop": 1,
    "EnableInstallerDetection": 1,
    "EnableVirtualization": 1,
    "EnableSecureUIAPaths": 1,
    "FilterAdministratorToken": 0,
}

QUARANTINE_NOTE = (
    "本工具不做直接删除：所有恶意文件会被移动到隔离区并记录 SHA-256，"
    "便于回溯与上报；确认无误后可在隔离区自行清空。"
)

# ---- 2026-12-11 新增：远控端口与遗留规则 ----
REMOTE_CONTROL_PORTS = (8041, 7070)   # ScreenConnect / AnyDesk

# 已知正常软件会从用户目录注册服务，避免误报（WPS 远程桌面插件）
KNOWN_LEGIT_SERVICE_PATH_MARKERS = (
    r"\kingsoft\wps\addons\\",
)

# 防火墙规则名/程序名中出现这些词，视为远控或木马残留
BAD_FIREWALL_RULE_HINTS = (
    "ntsvcf753", "runtimebroker6a2d", "screenconnect", "anydesk",
)


# ---- 2026-12-30 新增：Armorsteal / 假 OpenSpeedy（v1.5.0；v1.5.1 补充假站轮换样本）----
# 来源：2026-12-29 QQ 邮箱 OpenSpeedy.v3.5.1j(3).zip 隔离分析；2026-12-31 假站当前
# OpenSpeedy.v3.6.1an.zip 无外网 Wine 隔离复验（释放的 SysMon.py/xm_handler.py 哈希相同）
ARMORSTEAL_TASK_NAMES = ("syscheck2", "syscheckx", "sysheal")
ARMORSTEAL_DIR_MARKERS = (r"\windows\systemhealth\update",)
ARMORSTEAL_FILE_NAMES = ("sysmon.py", "xm_handler.py")
# 假站轮换过的文件名：OpenSpeedy.v3.5.1j(3).zip / v3.6.1m / v3.6.1al / v3.6.1an。
# 官方 Release 用 "OpenSpeedy-3.x.x-portable-signed.zip"（连字符），不使用这个 ".v3." 模式。
ARMORSTEAL_ARCHIVE_PREFIX = "openspeedy.v3."
ARMORSTEAL_LOG_NAMES = ("openspeedy-debug.log",)
ARMORSTEAL_DOMAINS = (
    "pymons.is", "pur.st", "phat.ph", "hellos.ws",
    "inque.st", "univalley.top", "supertrap.net", "delete.is",
)
ARMORSTEAL_URL_PATTERNS = (
    "openspeedy.app/__c2dbg",
    "/downloadables/configf.json",
    "xmrig-v2-3333.zip",
)
# The fake OpenSpeedy site and the file host its current download button points to.
# The file host is checked only for OpenSpeedy-named downloads; it is not an IoC
# for every unrelated download and is never used for automatic quarantine.
ARMORSTEAL_DOWNLOAD_HOSTS = ("openspeedy.app",)
ARMORSTEAL_DOWNLOAD_MIRROR_HOSTS = ("delete.is",)
ARMORSTEAL_TASK_TOKENS = (
    "systemhealth", "sysmon.py", "xm_handler.py",
    "syscheck2", "syscheckx", "sysheal",
)
ARMORSTEAL_HASHES = {
    "a47f66283993612a5df03fb41e980bf2509c2043f349ca7c1ae15684232ca0bb":
        ("OpenSpeedy.v3.5.1j(3).zip", "假 OpenSpeedy（Armorsteal）投递包"),
    "dd5d7548660e8b653cf6dee090d1a6cb3c15ba305da52df9b613aea7f49d3008":
        ("OpenSpeedy.exe", "Armorsteal 投递器（3.5.1j，150,785,024 B 无签名）"),
    "c65f1c13f5848e7ba53511be0e42a14efcc0388ba600be475b73806388939d5c":
        ("OpenSpeedy.v3.6.1m.zip", "假 OpenSpeedy（Armorsteal）投递包（假站 2026-12-29）"),
    "57db14e684079f7d597a7821749551dd8b21ad8c963bb1adf401d85e83241b39":
        ("OpenSpeedy.exe", "Armorsteal 投递器（3.6.1m，157,253,120 B 无签名）"),
    "6103b299cd978a928574e95864065da915e28dd63642f142f816678275c283af":
        ("OpenSpeedy.v3.6.1al.zip", "假 OpenSpeedy（Armorsteal）投递包（假站 2026-12-31 07:06）"),
    "aa8506ab87db1cc27f1bbfb4bbe2fa911bf7ccb22007435cd716a28ec1cca57c":
        ("OpenSpeedy.exe", "Armorsteal 投递器（3.6.1al，127,704,576 B 无签名）"),
    "da3e6e6b8dff2745d3b0d6fcdd3fea42849a217cbdd2e1bb2aac1d024832db4e":
        ("OpenSpeedy.v3.6.1an.zip", "假 OpenSpeedy（Armorsteal）投递包（假站 2026-12-31 10:32）"),
    "6a414969ba084237020d136a5cd96d1f9b0dd75dda674901275344cbfd765622":
        ("OpenSpeedy.exe", "Armorsteal 投递器（3.6.1an，179,029,504 B 无签名）"),
    "d3f928a9841ba0fe79183535653de99eeb7cdb4b5adbfa5d0475d0c9e4d6c6c9":
        ("SysMon.py", "Armorsteal 后门 / 控制器（PyArmor）"),
    "caa5175adfdbc0be9a5642a6388d759d3d183cf960e0ad7567c89022f174a356":
        ("xm_handler.py", "Armorsteal XMRig 挖矿管理器（PyArmor）"),
}
KNOWN_HASHES.update(ARMORSTEAL_HASHES)
BAD_DOMAINS = BAD_DOMAINS + ARMORSTEAL_DOMAINS
SUSPICIOUS_PATH_PATTERNS = SUSPICIOUS_PATH_PATTERNS + ARMORSTEAL_DIR_MARKERS
