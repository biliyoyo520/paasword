#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
pwd_core.py - Core functions for paasword derivation using GPG signatures.

This module contains the core logic for:
- GPG signature operations
- MPI parsing and hashing
- Key derivation (PBKDF2/Argon2)
- Password generation from bits
"""

import os
import re
import subprocess
import hashlib
import datetime

# Try argon2
use_argon2 = False
try:
    import argon2.low_level as argon2_low
    from argon2.low_level import Type as Argon2Type
    use_argon2 = True
except Exception:
    use_argon2 = False

# KDF / encoding config
DKLEN_BYTES = 32
PBKDF2_ITER = 200_000
VERSION_TAG = "v1"

# 可选的输出字符集：允许用户在导入本模块后覆盖；若未定义则使用默认值。
try:
    OUTPUT_ALPHABET  # 若用户在导入前已定义（不常见），此语句不会抛出异常
except NameError:
    OUTPUT_ALPHABET = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ1234567890!@#"

def set_output_alphabet(alph: str):
    """在运行时设置自定义字符集；必须为非空字符串。"""
    global OUTPUT_ALPHABET
    if not isinstance(alph, str) or not alph:
        raise ValueError("OUTPUT_ALPHABET must be a non-empty string")
    OUTPUT_ALPHABET = alph

def get_output_alphabet() -> str:
    """返回当前使用的字符集。"""
    return OUTPUT_ALPHABET

def run_cmd_bytes(cmd, timeout=None):
    """Run cmd and return CompletedProcess (stdout in bytes).
    Only allow commands whose executable basename starts with "gpg" (e.g. gpg, gpg2)."""
    if isinstance(cmd, (list, tuple)):
        if not cmd:
            raise ValueError("Empty command not allowed")
        exe = str(cmd[0])
    else:
        s = str(cmd).strip()
        if not s:
            raise ValueError("Empty command not allowed")
        exe = s.split()[0]

    if not os.path.basename(exe).startswith("gpg"):
        raise ValueError(f"Disallowed command executable: {exe!s}. Only OpenPGP 'gpg*' commands allowed.")

    try:
        return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(cmd, returncode=124, stdout=b"<timeout>\n")

def dt_to_gpg_fake_time(dt_str):
    if not dt_str:
        return None
    m = re.match(r"(\d{4})-(\d{2})-(\d{2})\s+(\d{2}):(\d{2}):(\d{2})", dt_str)
    if m:
        y, mo, d, h, mi, s = m.groups()
        return f"{y}{mo}{d}T{h}{mi}{s}"
    m2 = re.match(r"(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})", dt_str)
    if m2:
        return dt_str
    return None

def validate_fake_time(s=None, timestamp=None):
    """
    验证并返回用于 GPG 的 fake_time 字符串（格式: YYYYMMDDTHHMMSS）。
    - 若 s 提供且格式正确，直接返回 s。
    - 若 s 为空，则：
        * 若提供 timestamp（int/float/可数字字符串/同格式字符串），使用其生成/返回对应的 fake_time（timestamp 优先）。
        * 否则返回当前 UTC 时间作为 fake_time。
    返回: str (YYYYMMDDTHHMMSS)
    抛出: ValueError 当传入的 s 格式错误或传入的 timestamp 无法解析为有效时间时。
    """
    if s:
        if re.fullmatch(r"\d{8}T\d{6}", s):
            return s
        raise ValueError("fake_time must match YYYYMMDDTHHMMSS")

    # 如果提供了 timestamp，尝试解析并返回对应的 fake_time（优先）
    if timestamp is not None:
        # 数字时间戳（秒）
        if isinstance(timestamp, (int, float)) or (isinstance(timestamp, str) and timestamp.isdigit()):
            try:
                ts = int(float(timestamp))
                dt = datetime.datetime.utcfromtimestamp(ts)
                return dt.strftime("%Y%m%dT%H%M%S")
            except Exception:
                raise ValueError("invalid numeric timestamp for fake_time")
        # 直接传入已格式化的字符串
        if isinstance(timestamp, str) and re.fullmatch(r"\d{8}T\d{6}", timestamp):
            return timestamp
        raise ValueError("timestamp must be int/float/digits or YYYYMMDDTHHMMSS string")

    # 否则使用当前 UTC 时间作为默认值
    return datetime.datetime.utcnow().strftime("%Y%m%dT%H%M%S")

def normalize_domain(domain_input: str) -> str:
    from urllib.parse import urlparse
    if "://" in domain_input:
        parsed = urlparse(domain_input.strip())
        return (parsed.hostname or domain_input.strip()).lower()
    return domain_input.strip().lower()

def bytes_to_bitstring(b: bytes) -> str:
    return "".join(f"{byte:08b}" for byte in b)

def derive_argon2(secret: bytes, salt: bytes, dklen: int):
    return argon2_low.hash_secret_raw(secret=secret, salt=salt,
                                      time_cost=2, memory_cost=65536,
                                      parallelism=1, hash_len=dklen,
                                      type=Argon2Type.ID)

def derive_pbkdf2(secret: bytes, salt: bytes, dklen: int):
    return hashlib.pbkdf2_hmac("sha256", secret, salt, PBKDF2_ITER, dklen)

def sign_with_time(chpath, outfn, fake_time, gpg_homedir=None, signer_keyid=None):
    """执行签名；使用 "=" 形式避免 Windows 解析问题。"""
    if os.path.exists(outfn):
        os.remove(outfn)
    # Build gpg command; prefer explicit --homedir when provided
    if gpg_homedir:
        cmd = ["gpg", "--homedir", gpg_homedir, f"--faked-system-time={fake_time}", "--digest-algo", "SHA256", "--detach-sign", "--output", outfn]
        if signer_keyid:
            cmd += ["--local-user", signer_keyid]
        cmd += [chpath]
    else:
        cmd = ["gpg", f"--faked-system-time={fake_time}", "--digest-algo", "SHA256", "--detach-sign", "--output", outfn, chpath]

    p = run_cmd_bytes(cmd)
    return p

def parse_sig_created_unix(sigfile, gpg_homedir=None):
    cmd = ["gpg", "--list-packets", "--verbose", sigfile]
    if gpg_homedir:
        cmd = ["gpg", "--homedir", gpg_homedir, "--list-packets", "--verbose", sigfile]
    p = run_cmd_bytes(cmd, timeout=15)
    out = p.stdout.decode(errors="ignore")
    m = re.search(r"created\s+(\d+)", out)
    if m:
        try:
            return int(m.group(1)), out
        except Exception:
            return None, out
    return None, out

def _collect_hex_chunks_from_line(line: str) -> str:
    return "".join(ch for ch in line if ch in "0123456789abcdefABCDEF")

def parse_sig_mpi(sigfile, gpg_homedir=None):
    """
    解析签名主体（MPI）：
      - RSA：'data:' 后的十六进制（可能多行），聚合后作为单一 MPI。
      - ECDSA/EdDSA/DSA：解析 'r:' 与 's:' 两个 MPI，按 r||s 拼接。
    返回 (bytes or None, full_dump_text)
    """
    cmd = ["gpg", "--list-packets", "--verbose", sigfile]
    if gpg_homedir:
        cmd = ["gpg", "--homedir", gpg_homedir, "--list-packets", "--verbose", sigfile]
    p = run_cmd_bytes(cmd, timeout=15)
    out = p.stdout.decode(errors="ignore")
    lines = out.splitlines()

    # 1) RSA 的 "data:" 聚合
    hex_parts = []
    collecting = False
    for line in lines:
        if "data:" in line:
            idx = line.find("data:") + len("data:")
            part = _collect_hex_chunks_from_line(line[idx:])
            if part:
                hex_parts.append(part)
            collecting = True
            continue
        if collecting:
            if re.match(r"^\s*[0-9A-Fa-f ]+$", line):
                h = _collect_hex_chunks_from_line(line)
                if h:
                    hex_parts.append(h)
                continue
            else:
                break
    if hex_parts:
        try:
            return bytes.fromhex("".join(hex_parts)), out
        except Exception:
            pass

    # 2) ECDSA/EdDSA/DSA 的 r/s 形式
    r_hex = None; s_hex = None
    for line in lines:
        m_r = re.search(r"\br:\s*([0-9A-Fa-f ][0-9A-Fa-f ]+)$", line)
        m_s = re.search(r"\bs:\s*([0-9A-Fa-f ][0-9A-Fa-f ]+)$", line)
        if m_r:
            r_hex = _collect_hex_chunks_from_line(m_r.group(1))
        if m_s:
            s_hex = _collect_hex_chunks_from_line(m_s.group(1))
    if r_hex and s_hex:
        try:
            return bytes.fromhex(r_hex + s_hex), out
        except Exception:
            return None, out

    return None, out

def get_key_info_from_homedir(homedir):
    # return (keyid, algo, created_iso_or_none)
    try:
        p = run_cmd_bytes(["gpg", "--homedir", homedir, "--with-colons", "--list-keys"])
        out = p.stdout.decode(errors="ignore")
        keyid = None; algo = None; created = None
        for line in out.splitlines():
            parts = line.split(":")
            if parts and parts[0] == 'pub':
                # pub:<flags>:keylen:algo:keyid:created:...
                try:
                    algo_num = parts[3]
                    keyid = parts[4]
                    created_epoch = int(parts[5]) if parts[5].isdigit() else None
                    if created_epoch:
                        dt = datetime.datetime.fromtimestamp(created_epoch, datetime.timezone.utc)
                        created = dt.strftime('%Y-%m-%d %H:%M:%S')
                    algo_map = {'1':'RSA','17':'DSA','19':'ECDSA','22':'EdDSA'}
                    algo = algo_map.get(algo_num, None)
                    break
                except Exception:
                    continue
        return keyid, algo, created
    except Exception:
        return None, None, None

def bits_to_crockford(bitstr: str, out_chars: int) -> str:
    """
    将比特串映射到用户指定字符表（OUTPUT_ALPHABET）。
    - 使用每字符所需的最小 bit 数（bits_per_char）进行切分。
    - 当生成的整数超出字符表时，使用取模（val % n）以利用全部 bits。
    - 保证 deterministic。
    """
    ALPH = OUTPUT_ALPHABET
    n = len(ALPH)
    # 计算每字符需要的 bits
    bits_per_char = 1
    while (1 << bits_per_char) < n:
        bits_per_char += 1

    needed_bits = bits_per_char * out_chars
    if len(bitstr) < needed_bits:
        bitstr = bitstr.ljust(needed_bits, "0")
    else:
        bitstr = bitstr[:needed_bits]

    chars = []
    for i in range(0, needed_bits, bits_per_char):
        val = int(bitstr[i:i+bits_per_char], 2)
        val = val % n
        chars.append(ALPH[val])
    return "".join(chars)
