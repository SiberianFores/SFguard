# -*- coding: utf-8 -*-
"""联络与反馈信息（原「支持作者 / 赞助」板块已移除）。"""

AUTHOR = "SiberianFores"

INTRO = "遇到问题、有建议，或发现可疑样本，欢迎通过以下方式联络作者。"
INTRO_EN = ("Questions, suggestions, or a suspicious sample to report? "
            "Reach the author via:")

CONTACTS = [
    ("邮箱", "781028500@qq.com"),
    ("GitHub", "github.com/SiberianFores"),
    ("公众号", "西森小屋"),
]

CONTACTS_EN = [("Email", "781028500@qq.com"),
               ("GitHub", "github.com/SiberianFores"),
               ("WeChat", "西森小屋")]


def intro() -> str:
    from . import i18n

    return INTRO_EN if i18n.is_en() else INTRO


def contacts() -> list:
    from . import i18n

    return CONTACTS_EN if i18n.is_en() else CONTACTS
