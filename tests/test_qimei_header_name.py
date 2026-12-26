"""生成器配置的 HTTP header 名校验：合法 token 字符与非法字符。

## 回归背景

PR #214 重打 `_HEADER_NAME` 正则时手误删掉了 `_`，字符类从 58 变 57：

    main : r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+"
    PR   : r"[!#$%&'*+\-.^`|~0-9A-Za-z]+"      ← 少了 _

后果：任何 header 名带下划线的生成器配置（`ual_access_requestid` 这类
指纹头里很常见）升级后直接判非法。上游 `tests/` 里**没有任何用例覆盖
`invalid name` 这条分支**，所以测试是绿的 —— 这个文件补上。

`_` 是 RFC 7230 token 的合法字符，必须接受。
"""
from __future__ import annotations

import base64
import builtins
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import sys
import tempfile

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


SOURCE = (Path(__file__).resolve().parents[1]
          / "admin/platform/marvis/core/qimei_generate.py")

#: RFC 7230 `token` 的完整合法字符集（含 `_`，这正是被误删的那个）。
#: 顺序随意，这里按 ASCII 排列便于肉眼核对。
RFC7230_TOKEN_CHARS = (
    "!#$%&'*+-.^_`|~"
    "0123456789"
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "abcdefghijklmnopqrstuvwxyz"
)


@pytest.fixture
def tmp_path():
    with tempfile.TemporaryDirectory(prefix="qimei-header-name-") as d:
        yield Path(d)


@pytest.fixture(scope="module")
def generator():
    spec = importlib.util.spec_from_file_location(
        "qimei_generate_header_name", SOURCE)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def rsa_pem():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")


def _config(rsa_pem: str, headers: dict) -> dict:
    return {
        "schema": 1,
        "app_key": "synthetic-public-app",
        "app_version": "1.0-test",
        "endpoint": "https://qimei.example.invalid/experimental",
        "headers": headers,
        "header": {"7": "Synthetic OS", "10": "0" * 32,
                   "11": "Synthetic.exe", "12": "net_0"},
        "device": {"24": "Synthetic CPU", "25": "SYNTHETIC-CPU",
                   "49": 0, "53": 0, "54": '{"C:":"0_1234abcd_0"}',
                   "55": '{"0":"Synthetic SSD"}', "56": "{synthetic}",
                   "57": "C:#{synthetic}#0"},
        "inner_version": 1,
        "inner_key_hex": bytes(range(16)).hex(),
        "signing": {"version": 0, "seed8_hex": "00" * 8,
                    "tail4_hex": "00" * 4, "enabled": True},
        "rsa_public_key_pem": rsa_pem,
        "timeout_seconds": 3.0,
    }


def _load(tmp_path: Path, generator, config: dict) -> dict:
    path = tmp_path / "config.json"
    path.write_text(json.dumps(config), encoding="utf-8")
    return generator.load_config(str(path))


# ---------------------------------------------------------------------------
# 1. 字符集本身：直接对着正则断
# ---------------------------------------------------------------------------

def test_header_name_regex_accepts_every_rfc7230_token_char(generator):
    """`_HEADER_NAME` 必须接受 RFC 7230 token 的每一个合法字符。

    这条用例在 `_` 被删掉时会立刻失败（`_` 在其中）。
    """
    pattern = generator._HEADER_NAME
    for ch in RFC7230_TOKEN_CHARS:
        assert pattern.fullmatch(ch) is not None, (
            "header 名字符 %r 被正则拒绝；字符类应为 RFC 7230 token" % ch)


def test_header_name_regex_accepts_underscore_explicitly(generator):
    """单独锁住下划线 —— 这是 PR #214 漏掉的那个字符。"""
    assert generator._HEADER_NAME.fullmatch("_") is not None
    assert generator._HEADER_NAME.fullmatch("ual_access_requestid") is not None
    assert generator._HEADER_NAME.fullmatch("X_Synthetic_Header") is not None


def test_header_name_regex_matches_ascii_token_definition(generator):
    """与标准 ASCII token 定义等价（不接受空串、空格、控制字符、非 ASCII）。"""
    pattern = generator._HEADER_NAME
    assert pattern.fullmatch("") is None
    for bad in (" ", "X Y", "X\tY", "X\r\nY", "X:Y", "X/Y", "X(Y)",
                "X,Y", "X@Y", "X[Y]", "X{Y}", "X\"Y", "X\\Y",
                "héader", "头部"):
        assert pattern.fullmatch(bad) is None, "%r 不该被接受" % bad


def test_header_name_regex_char_class_is_exactly_rfc7230(generator):
    """字符类比标准集合多一个或少一个都要报错（防止再次手误）。

    做法：逐个探测可打印 ASCII 字符，收集被接受的集合，与标准集合比对。
    """
    pattern = generator._HEADER_NAME
    accepted = {chr(code) for code in range(0x21, 0x7f)
                if pattern.fullmatch(chr(code)) is not None}
    expected = set(RFC7230_TOKEN_CHARS)
    assert accepted == expected, (
        "字符类与 RFC 7230 token 不一致：多出 %s，缺少 %s"
        % (sorted(accepted - expected), sorted(expected - accepted)))


# ---------------------------------------------------------------------------
# 2. 端到端：配置里用带下划线的 header 名必须能通过 load_config
# ---------------------------------------------------------------------------

def test_config_accepts_header_name_with_underscore(tmp_path, generator, rsa_pem):
    """带下划线的 header 名要能通过完整配置校验（作者实测的形态）。"""
    headers = {
        "Content-Type": "application/json",
        "ual_access_requestid": "regression",
        "X_Synthetic_Header": "ok",
        "_leading_underscore": "ok",
        "trailing_underscore_": "ok",
    }
    loaded = _load(tmp_path, generator, _config(rsa_pem, headers))
    assert loaded["headers"] == headers


@pytest.mark.parametrize("name", [
    "X Synthetic",      # 空格
    "X\tY",             # tab
    "X:Y",              # 冒号
    "X/Y",              # 斜杠
    "X@Y",              # @
    "X[Y]",             # 方括号
    "",                 # 空
])
def test_config_rejects_invalid_header_name(tmp_path, generator, rsa_pem, name):
    """非法 header 名仍要被拒绝（修复不能放水）。"""
    headers = {"Content-Type": "application/json", name: "v"}
    with pytest.raises(generator.QimeiGeneratorError):
        _load(tmp_path, generator, _config(rsa_pem, headers))


def test_config_accepts_all_token_chars_as_header_name(tmp_path, generator, rsa_pem):
    """每个合法字符单独作 header 名都要能过关。"""
    for ch in RFC7230_TOKEN_CHARS:
        headers = {"Content-Type": "application/json", ch: "v"}
        loaded = _load(tmp_path, generator, _config(rsa_pem, headers))
        assert loaded["headers"][ch] == "v", "%r 作为 header 名被拒绝" % ch
