#!/usr/bin/env python3
# tests/fixtures/gen_w6_fixtures.py — W6 确定性签名样本生成器（纯 Python 标准库）。
#
# 目的：
#   1) 把 `verify_wbtest.mbt` 中 11 个内嵌（inline）签名样本的生成过程固化为脚本，
#      使样本可复现、可审计，闭合 tests/ASSETS.md 的「哈希 + 来源口径」账本约定；
#   2) 生成独立文件样本 `tests/fixtures/fx-multidex-v1v2v3.apk`：一个受控自建、
#      逐字节可复现的 v1 + v2 + v3 组合签名多 dex APK，用于容器/签名/CLI/E2E 与
#      README 可复现示例（替代已移除的来源待核样本）。
#
# 依赖：仅 Python 标准库。早期版本使用第三方 `cryptography` 生成固定测试证书与
# RSA 签名；现改为：
#   - RSA 私钥仍为本文件内嵌的**仅测试用**固定密钥（PKCS#8 PEM，见 TEST_KEY_PEM），
#     由本文件的极小 DER 解析器读出 n / e / d；
#   - 自签证书为固定确定性产物，字节以内嵌常量给出（CERT_DER，SHA-256 在注释中）；
#   - PKCS#1 v1.5 与 RSA-PSS 签名均按 RFC 8017 手工编码后做模幂，逐字节确定；
#   - 因此本脚本可在任意只装有 Python 3 的 CI/审核环境重放，不引入第三方依赖。
#
# 口径：
#   - 所有样本由本脚本确定性合成。RSA 私钥为**仅测试用**的固定内嵌密钥（见
#     TEST_KEY_PEM），证书由该密钥自签（固定序列号 / 固定有效期 / PKCS#1 v1.5）。
#   - PKCS#1 v1.5 签名天然确定；RSA-PSS 的 salt 在标准库 API 中随机，故此处按
#     RFC 8017 §9.1.1 手工编码 EMSA-PSS（固定 salt = 0x5a * hLen），再 `pow(m, d, n)`。
#     这与本库 `rsa_verify_pss`（salt 长度 = hLen，Android 口径）一致。
#   - v2/v3/v3.1 容器为最小伪 APK：8 字节前缀 + APK Signing Block + 仅含 EOCD 的
#     空中央目录。内容摘要按 AOSP 分块口径（0xa5 || chunk_len || chunk，外层
#     0x5a || count || digests，EOCD 中央目录偏移改写为签名块起始偏移）。
#   - v1 为真实 ZIP（stored）：AndroidManifest.xml + MANIFEST.MF + TEST.SF + TEST.RSA。
#   - 组合样本为真实 ZIP（stored，数据区 4 字节对齐）：4 个内容条目 + v1 META-INF
#     签名条目 + v2/v3 APK Signing Block（3 个区段内容摘要覆盖条目区 / 中央目录 / EOCD）。
#
# 用法：
#   python tests/fixtures/gen_w6_fixtures.py --check verify_wbtest.mbt
#       校验 inline 十六进制与生成结果逐字节一致（不一致退出码 1）。
#   python tests/fixtures/gen_w6_fixtures.py --emit-hex
#       打印 JSON: {名称: 十六进制}，供人工更新 inline。
#   python tests/fixtures/gen_w6_fixtures.py --out DIR
#       将全部 12 个 .apk 写到 DIR（含 11 个 inline 样本 + 1 个文件样本），供人工检查；
#       默认不写文件，避免二进制意外入库。
#   python tests/fixtures/gen_w6_fixtures.py --write-file-fixtures
#       只把应入库的文件样本写到 tests/fixtures/（当前为 fx-multidex-v1v2v3.apk）。
#   python tests/fixtures/gen_w6_fixtures.py --check-file-fixtures
#       校验 tests/fixtures/ 下的文件样本与生成结果逐字节一致（不一致退出码 1）。
#   python tests/fixtures/gen_w6_fixtures.py --sha256
#       打印每个样本的 SHA-256（登记 tests/ASSETS.md 用）。

import argparse
import base64
import hashlib
import json
import re
import struct
import sys
import zlib
from pathlib import Path

# ---------------------------------------------------------------------------
# 固定测试密钥（仅用于合成 fixture，绝不可用于任何真实用途）。
# ---------------------------------------------------------------------------

TEST_KEY_PEM = b"""-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC1KPu1gixt0aQ0
osLNfvHX/RazMh+vJuTR+2OrFJyWDbZZKQTeIM7pM2FxBnhUQpeAjIPK5svNeX2g
TgEoTM9sKYmfJx8uEk4zo+jYAl7MW5OCnySV1WCKXQw2AM46gPkmr9JySF/Jtu0L
G5EfRmZY10uwANDJzq2hz3mKps5ahw0Gv9e4og2iT7THnIBJHbN1zmRO+XLE4JSi
Po1iC5JCoStm557JHNf/Pc0cfoGRDjLEd6iHtWiMPBa1XYr831YmzDISINjUM+7x
IDmx695A8nc98FF5m+upMeNUQuUNYyyG3fButvsqMBgU3RrdnMRtVISA5VqOYBgO
G63Oiw5ZAgMBAAECggEAQ6Nin3lTx0jvqytd2kXcXA1FrXA4fjfiVTgsFVMjx66k
95MmGx1aw50Ic5+7y5H1aOyNxHL5guUqb3DQY9CR3UuA86gyrwvsoMFBDW2NIXXL
lIiAq2S4n9Bv37XbSeKfo78frsWw5epjhLMtMuUhD2iK/NLBIagGEhUZxxfSkd+b
klQ/YSG4mzNUbRvc8250A+a56AEBf1XRXyQ07c2knQouSHoFpfd7zD0xxLSP4aKU
B+o0mcia4JvDQcqowdFuxabf9dngE41aA7QKLA/AoUleLYICqeaoA5BdOJ3x4U13
OcyUUce4FuS7808PL0GaqBlh4VcrwzkK8pk1lMXFRQKBgQDh0b2yEwDO1d3uX9xg
8W8R8L+AO5Imh2DPPcpeNtRH5Ee2Wn1XFQhYpkYhuRZLnGRBrzKKS+qIydksrS12
8uZ60jEFEhRaxcCqY8wFyigp10FJQ5r8qoWm7O792qnMVS43rJKoLJAY81nhARNQ
wiPEBS33jUUNpdPYouB6VPEXjwKBgQDNX0G38lknJPSZNuDhBsYKa7NRMGfbhvYk
xuBXiC1g4Ego6Ha6lCXjW9g6/mbAGMZMPuWNAfSHFvzV8v4CxXP6/P/OMccGJ6uR
y0Zvj1FTFRrn6efaVCRiBv0trMm1k7YF91Qp10pXaoBFCI/q9JOLjrQVbHmGv/eJ
Nm/wcZrHlwKBgQDLkhC4H3ly/El9Qt2gZwYB3k5Eg29VXGVhbgqotDTaOmiLczfa
8RL9F6fRbtEyiGG49P9SvO1JMu2c4OFDgeVUg3e9YncG/Y6aDC04au2aCnrIWTG2
5OJngOBR6HV5xrBLcD8lbEbat0YnGJkZDGrBowm1SJ0fmIZJnUtP/JL68QKBgDo/
tkgR+K9dj/KU2ht47FqwSV/RtuNQ2Cd+MMsi2JwNgOn5ZRNuSYC+4Al7dnEtlbCy
djEUSOK35mZYUStADbE2aOd2vthEECl92jByGcLSzZrRgO0vyFH1YYG+7EcP6iSv
DbQAWBmLH251Czy8ucxvYSxiY+WQNQk5423zCs9pAoGBAIXonmO0BY/3w39PHRSc
WR27c3aUv6rhuAmZW1pjLNDbw0RocRZb0S72/TaNGrypeC5DZ1wRiFmuFn3uXeRQ
7j29wew/+HDeV1gravrt9bOO5Y6zjVXIPrdrIkPz9jGHs5iAmGYc0IQHaa0SMxWU
2c+UU52vmf4XM2YTsZIab2+r
-----END PRIVATE KEY-----
"""

SUBJECT_CN = "w6 fixture"
CERT_SERIAL = 0x40E75D63F15B770A0AECD6C4A99D8F3C487821E4
NOT_BEFORE = "200101000000Z"
NOT_AFTER = "400101000000Z"

# 固定自签测试证书 DER（719 B，SHA-256 c77bb3a69ea42d57cc35f2c0c5b4fcc9304c4873ce630eb8131fb24cdd5d43）。
# 由 TEST_KEY_PEM 对应公钥按固定序列号 / 有效期 / BasicConstraints(critical, CA) 自签，
# PKCS#1 v1.5 + SHA-256。作为确定性常量内嵌，避免生成流程依赖第三方 X.509 库。
CERT_DER_HEX = (
    "308202cb308201b3a003020102021440e75d63f15b770a0aecd6c4a99d8f3c487821e4300d06092a864886f70d01010b050030153113301106035504"
    "030c0a77362066697874757265301e170d3230303130313030303030305a170d3430303130313030303030305a30153113301106035504030c0a7736"
    "206669787475726530820122300d06092a864886f70d01010105000382010f003082010a0282010100b528fbb5822c6dd1a434a2c2cd7ef1d7fd16b3"
    "321faf26e4d1fb63ab149c960db6592904de20cee93361710678544297808c83cae6cbcd797da04e01284ccf6c29899f271f2e124e33a3e8d8025ecc"
    "5b93829f2495d5608a5d0c3600ce3a80f926afd272485fc9b6ed0b1b911f466658d74bb000d0c9ceada1cf798aa6ce5a870d06bfd7b8a20da24fb4c7"
    "9c80491db375ce644ef972c4e094a23e8d620b9242a12b66e79ec91cd7ff3dcd1c7e81910e32c477a887b5688c3c16b55d8afcdf5626cc321220d8d4"
    "33eef12039b1ebde40f2773df051799beba931e35442e50d632c86ddf06eb6fb2a301814dd1add9cc46d548480e55a8e60180e1badce8b0e59020301"
    "0001a3133011300f0603551d130101ff040530030101ff300d06092a864886f70d01010b0500038201010084f65a60e3c2dcf409cab96310278be3cd"
    "1e7850f1d0d63976f812c7e85ee247c44c10625a419beff8f449dd283a49068e5036688c876923f1d6b4cef8e6c71343d0676c79c22e29c6a54046ac"
    "ee6a90fb90e124f03e4d1ef818de29cf5ce29695f27beee889edcb6d796076c7e5945178378a6e4d8e28bb3f153e19fc5579d07beeafa67adf82ddbc"
    "59007a998a416d9b3fb1a57b0c92309c8326d4169add6192aa6cda7dcc6e9ce8e7adcac0195275b63aeff8ccc428209127bfa2a86a9e7deff9f4b292"
    "8dc0121d12d0ca14c2edf8032f3799e5f5cc6a0af25b4ed1957db9eec8e48eadf6ba2aa895b382b10c257d5a75b9befae8cbe79294e495aaf9b46b"
)
CERT_DER = bytes.fromhex(CERT_DER_HEX)

# 签名方案 ID（Android 口径）
SIG_ID_V2 = 0x7109871A
SIG_ID_V3 = 0xF05368C0
SIG_ID_V31 = 0x1B93AD61

# 内容摘要 / 签名算法 ID
ALG_PSS_SHA256 = 0x0101
ALG_PSS_SHA512 = 0x0102
ALG_PKCS1_SHA256 = 0x0103
ALG_PKCS1_SHA512 = 0x0104
ALG_ECDSA_SHA256 = 0x0201

APK_SIG_BLOCK_MAGIC = b"APK Sig Block 42"


# ---------------------------------------------------------------------------
# DER 基元
# ---------------------------------------------------------------------------

OID_SIGNED_DATA = bytes.fromhex("2a864886f70d010702")
OID_DATA = bytes.fromhex("2a864886f70d010701")
OID_CONTENT_TYPE = bytes.fromhex("2a864886f70d010903")
OID_MESSAGE_DIGEST = bytes.fromhex("2a864886f70d010904")
OID_SIGNING_TIME = bytes.fromhex("2a864886f70d010905")
OID_RSA_ENCRYPTION = bytes.fromhex("2a864886f70d010101")
OID_SHA256 = bytes.fromhex("608648016503040201")
OID_SHA512 = bytes.fromhex("608648016503040203")
OID_CN = bytes.fromhex("550403")

# PKCS#1 v1.5 DigestInfo 前缀（RFC 8017 §9.2 note：SHA-256 / SHA-512）。
DIGEST_INFO_PREFIX = {
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
    "sha512": bytes.fromhex("3051300d060960864801650304020305000440"),
}


def der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def der_tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + der_len(len(body)) + body


def der_seq(*items: bytes) -> bytes:
    return der_tlv(0x30, b"".join(items))


def der_set(*items: bytes) -> bytes:
    return der_tlv(0x31, b"".join(items))


def der_oid(content: bytes) -> bytes:
    return der_tlv(0x06, content)


def der_int(v: int) -> bytes:
    body = v.to_bytes(max(1, (v.bit_length() + 7) // 8), "big")
    if body[0] & 0x80:
        body = b"\x00" + body
    return der_tlv(0x02, body)


def der_octets(data: bytes) -> bytes:
    return der_tlv(0x04, data)


def alg_id(oid: bytes) -> bytes:
    return der_seq(der_oid(oid), der_tlv(0x05, b""))


def name_der() -> bytes:
    atv = der_seq(der_oid(OID_CN), der_tlv(0x0C, SUBJECT_CN.encode()))
    return der_seq(der_set(atv))


def der_read(b: bytes, off: int) -> tuple[int, int, int]:
    """读取一个 DER TLV；返回 (tag, body_start, end)。短/长格式均支持。"""
    if off + 2 > len(b):
        raise ValueError("DER TLV out of range")
    tag = b[off]
    l0 = b[off + 1]
    if l0 < 0x80:
        body = off + 2
        return tag, body, body + l0
    n = l0 & 0x7F
    if n == 0 or n > 4 or off + 2 + n > len(b):
        raise ValueError("unsupported DER length")
    length = int.from_bytes(b[off + 2 : off + 2 + n], "big")
    body = off + 2 + n
    return tag, body, body + length


# ---------------------------------------------------------------------------
# 密钥（PKCS#8 PEM → n / e / d）与证书 / SPKI
# ---------------------------------------------------------------------------


def load_rsa_private_numbers(pem: bytes) -> tuple[int, int, int]:
    text = pem.decode()
    b64 = "".join(
        line.strip()
        for line in text.splitlines()
        if line.strip() and not line.strip().startswith("-----")
    )
    der = base64.b64decode(b64)
    tag, body, end = der_read(der, 0)
    if tag != 0x30:
        raise ValueError("PKCS#8: expected SEQUENCE")
    pos = body
    children = []
    while pos < end:
        t, b2, e2 = der_read(der, pos)
        children.append((t, der[b2:e2]))
        pos = e2
    # PrivateKeyInfo = SEQUENCE { version, AlgorithmIdentifier, OCTET STRING { RSAPrivateKey } }
    octet = children[2][1]
    tag, body2, end2 = der_read(octet, 0)
    if tag != 0x30:
        raise ValueError("PKCS#8: expected inner RSAPrivateKey SEQUENCE")
    seq = octet[body2:end2]
    pos = 0
    ints = []
    while pos < len(seq):
        t, b3, e3 = der_read(seq, pos)
        if t == 0x02:
            ints.append(int.from_bytes(seq[b3:e3], "big"))
        pos = e3
    if len(ints) < 4:
        raise ValueError("PKCS#8: incomplete RSAPrivateKey")
    return ints[1], ints[2], ints[3]  # n, e, d


RSA_N, RSA_E, RSA_D = load_rsa_private_numbers(TEST_KEY_PEM)


def build_rsa_spki(n: int, e: int) -> bytes:
    """构造 rsaEncryption SubjectPublicKeyInfo（DER）。"""
    rsa_pub = der_seq(der_int(n), der_int(e))
    rsa_alg = der_seq(der_oid(OID_RSA_ENCRYPTION), der_tlv(0x05, b""))
    return der_seq(rsa_alg, der_tlv(0x03, b"\x00" + rsa_pub))


SPKI_DER = build_rsa_spki(RSA_N, RSA_E)
MODULUS_BYTES = (RSA_N.bit_length() + 7) // 8


class _HashAlg:
    """极简 hash 算法描述（替代 cryptography 的 hashes 枚举）。"""

    def __init__(self, name: str):
        self.name = name

    def __call__(self):
        return self


SHA256 = _HashAlg("sha256")
SHA512 = _HashAlg("sha512")


def sign_pkcs1(msg: bytes, hash_alg) -> bytes:
    """RSASSA-PKCS1-v1_5 签名（RFC 8017 §8.2），确定性。"""
    prefix = DIGEST_INFO_PREFIX[hash_alg().name]
    digest = hashlib.new(hash_alg().name, msg).digest()
    t = prefix + digest
    k = MODULUS_BYTES
    if k < len(t) + 11:
        raise ValueError("RSA modulus too short for PKCS#1 v1.5")
    em = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    s = pow(int.from_bytes(em, "big"), RSA_D, RSA_N)
    return s.to_bytes(k, "big")


def mgf1(seed: bytes, length: int, hash_alg) -> bytes:
    out = b""
    counter = 0
    while len(out) < length:
        h = hashlib.new(hash_alg().name)
        h.update(seed + counter.to_bytes(4, "big"))
        out += h.digest()
        counter += 1
    return out[:length]


def sign_pss(msg: bytes, hash_alg) -> bytes:
    """RFC 8017 §9.1.1，salt 长度 = hLen，固定 salt = 0x5a*hLen（确定性）。"""
    n = RSA_N
    d = RSA_D
    k = (n.bit_length() + 7) // 8
    em_bits = n.bit_length() - 1
    em_len = (em_bits + 7) // 8
    h = hashlib.new(hash_alg().name)
    h.update(msg)
    m_hash = h.digest()
    h_len = len(m_hash)
    salt = b"\x5a" * h_len
    hh = hashlib.new(hash_alg().name)
    hh.update(b"\x00" * 8 + m_hash + salt)
    h_val = hh.digest()
    ps = b"\x00" * (em_len - h_len - h_len - 2)
    db = ps + b"\x01" + salt
    db_mask = mgf1(h_val, em_len - h_len - 1, hash_alg)
    masked = bytes(a ^ b for a, b in zip(db, db_mask))
    unused = 8 * em_len - em_bits
    if unused:
        masked = bytes([masked[0] & (0xFF >> unused)]) + masked[1:]
    em = masked + h_val + b"\xBC"
    s = pow(int.from_bytes(em, "big"), d, n)
    return s.to_bytes(k, "big")


# ---------------------------------------------------------------------------
# v2 / v3 / v3.1 容器
# ---------------------------------------------------------------------------

PREFIX = bytes(range(8))  # 伪 APK 前 8 字节（内容摘要覆盖对象）


def chunk_digest(chunk: bytes, hash_alg) -> bytes:
    h = hashlib.new(hash_alg().name)
    h.update(b"\xa5" + struct.pack("<I", len(chunk)) + chunk)
    return h.digest()


def content_digest(hash_alg, signing_block_off: int = 8) -> bytes:
    """AOSP 内容摘要：prefix 分块 + 空中央目录 + EOCD（cd_off 改写为块起始偏移）。"""
    eocd = bytearray(22)
    eocd[0:4] = b"PK\x05\x06"
    # cd_size = 0, 条目数 = 0
    struct.pack_into("<I", eocd, 16, signing_block_off)
    outer = (
        b"\x5a"
        + struct.pack("<I", 2)
        + chunk_digest(PREFIX, hash_alg)
        + chunk_digest(bytes(eocd), hash_alg)
    )
    h = hashlib.new(hash_alg().name)
    h.update(outer)
    return h.digest()


def u32(v: int) -> bytes:
    return struct.pack("<I", v)


def build_signed_data(digest: bytes, digest_alg_id: int) -> bytes:
    rec = u32(digest_alg_id) + u32(len(digest)) + digest
    digests = u32(len(rec)) + rec
    certs = u32(len(CERT_DER)) + CERT_DER
    return u32(len(digests)) + digests + u32(len(certs)) + certs + u32(0)


def build_value_from_signed_data(
    signed_data: bytes,
    sig_alg_id: int,
    signature: bytes,
    sdk: tuple[int, int] | None = None,
) -> bytes:
    """由已算好的 signed_data / 签名值装配 v2/v3/v3.1 scheme value。"""
    sig_rec = u32(sig_alg_id) + u32(len(signature)) + signature
    sigs = u32(len(sig_rec)) + sig_rec
    signer = (
        u32(len(signed_data))
        + signed_data
        + (u32(sdk[0]) + u32(sdk[1]) if sdk is not None else b"")
        + u32(len(sigs))
        + sigs
        + u32(len(SPKI_DER))
        + SPKI_DER
    )
    # value = 序列长度 + { signer 长度 + signer }（当前仅 1 个 signer）。
    seq = u32(len(signer)) + signer
    return u32(len(seq)) + seq


def build_value(
    sig_alg_id: int,
    signature: bytes,
    hash_alg,
    sdk: tuple[int, int] | None = None,
) -> bytes:
    # AOSP 口径：signed data 的 digests 序列里，每条记录的 ID 是**签名算法 ID**，
    # 而该记录携带的 digest 是用「该签名算法绑定的内容摘要算法」算出的。
    # 因此摘要记录 ID 必须与本次签名算法 ID 一致（否则样本与真实 APK 脱节，
    # 无法覆盖 0x0104/0x0201 等分支）。内容摘要算法由 sig_alg_id 决定：
    #   0x0102/0x0104/0x0202 → SHA-512；0x0101/0x0103/0x0201/0x0301 → SHA-256。
    digest_alg_id = sig_alg_id
    signed_data = build_signed_data(content_digest(hash_alg), digest_alg_id)
    return build_value_from_signed_data(signed_data, sig_alg_id, signature, sdk)


def build_apk(scheme_id: int, value: bytes) -> bytes:
    pair = struct.pack("<Q", len(value) + 4) + u32(scheme_id) + value
    block_size = len(pair) + 24
    block = (
        struct.pack("<Q", block_size)
        + pair
        + struct.pack("<Q", block_size)
        + APK_SIG_BLOCK_MAGIC
    )
    eocd = bytearray(22)
    eocd[0:4] = b"PK\x05\x06"
    struct.pack_into("<I", eocd, 16, len(PREFIX) + len(block))
    return PREFIX + block + bytes(eocd)


def make_v2(sig_alg_id: int, tamper: bool = False, hash_alg=SHA256, pss=False) -> bytes:
    # 先构造一次 signed_data 取签名对象（内容摘要与块长度无关，确定性成立）。
    provisional = build_value(sig_alg_id, b"\x00" * MODULUS_BYTES, hash_alg)
    signed_data = extract_signed_data(provisional)
    signature = sign_pss(signed_data, hash_alg) if pss else sign_pkcs1(signed_data, hash_alg)
    if tamper:
        signature = signature[:-1] + bytes([signature[-1] ^ 0x01])
    value = build_value(sig_alg_id, signature, hash_alg)
    assert extract_signed_data(value) == signed_data, "signed_data must be stable"
    return build_apk(SIG_ID_V2, value)


def extract_signed_data(value: bytes) -> bytes:
    """取 signer 的 signed_data 内容字节（不含长度前缀）。"""
    seq_len = struct.unpack_from("<I", value, 0)[0]
    seq = value[4 : 4 + seq_len]
    signer_len = struct.unpack_from("<I", seq, 0)[0]
    signer = seq[4 : 4 + signer_len]
    sd_len = struct.unpack_from("<I", signer, 0)[0]
    return signer[4 : 4 + sd_len]


def make_v3(scheme_id: int) -> bytes:
    provisional = build_value(ALG_PKCS1_SHA256, b"\x00" * MODULUS_BYTES, SHA256, sdk=(24, 34))
    signed_data = extract_signed_data(provisional)
    signature = sign_pkcs1(signed_data, SHA256)
    value = build_value(ALG_PKCS1_SHA256, signature, SHA256, sdk=(24, 34))
    assert extract_signed_data(value) == signed_data
    return build_apk(scheme_id, value)


def make_ecdsa() -> bytes:
    fake_sig = hashlib.sha512(b"w6 ecdsa placeholder").digest() * 2  # 128 字节
    value = build_value(ALG_ECDSA_SHA256, fake_sig, SHA256)
    return build_apk(SIG_ID_V2, value)


# ---------------------------------------------------------------------------
# v1（JAR 签名）
# ---------------------------------------------------------------------------

MANIFEST_XML = bytes.fromhex("03000800") + b"\x00" * 16
DOS_TIME = 0x7C51
DOS_DATE = 0x5D72


def zip_build(entries) -> bytes:
    out = bytearray()
    cd = bytearray()
    for name, data in entries:
        nb = name.encode()
        crc = zlib.crc32(data) & 0xFFFFFFFF
        off = len(out)
        out += struct.pack(
            "<IHHHHHIIIHH",
            0x04034B50, 20, 0, 0, DOS_TIME, DOS_DATE, crc, len(data), len(data), len(nb), 0,
        )
        out += nb + data
        cd += struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50, 20, 20, 0, 0, DOS_TIME, DOS_DATE, crc, len(data), len(data),
            len(nb), 0, 0, 0, 0, 0, off,
        )
        cd += nb
    cd_off = len(out)
    out += cd
    out += struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, len(entries), len(entries), len(cd), cd_off, 0)
    return bytes(out)


def build_manifest_xml_digest_b64() -> str:
    return base64.b64encode(hashlib.sha256(MANIFEST_XML).digest()).decode()


def build_manifest_mf(b64: str, with_created_by: bool) -> bytes:
    lines = ["Manifest-Version: 1.0\r\n"]
    if with_created_by:
        lines.append("Created-By: fixture\r\n")
    lines.append("\r\n")
    lines.append("Name: AndroidManifest.xml\r\n")
    lines.append("SHA-256-Digest: " + b64 + "\r\n")
    lines.append("\r\n")
    return "".join(lines).encode()


def build_sf(manifest_bytes: bytes, with_created_by: bool) -> bytes:
    b64 = base64.b64encode(hashlib.sha256(manifest_bytes).digest()).decode()
    lines = ["Signature-Version: 1.0\r\n"]
    if with_created_by:
        lines.append("Created-By: fixture\r\n")
    lines.append("SHA-256-Digest-Manifest: " + b64 + "\r\n")
    lines.append("\r\n")
    return "".join(lines).encode()


def build_signing_time() -> bytes:
    # UTCTime 固定值（2026-11-18 07:34:34Z），保证确定性。
    return der_tlv(0x17, b"261118073434Z")


def build_cms(sf_bytes: bytes, with_attrs: bool, tamper: bool) -> bytes:
    attrs = []
    if with_attrs:
        attrs.append(
            der_seq(
                der_oid(OID_CONTENT_TYPE),
                der_set(der_oid(OID_DATA)),
            )
        )
        attrs.append(
            der_seq(
                der_oid(OID_MESSAGE_DIGEST),
                der_set(der_octets(hashlib.sha256(sf_bytes).digest())),
            )
        )
        attrs.append(
            der_seq(
                der_oid(OID_SIGNING_TIME),
                der_set(build_signing_time()),
            )
        )
        attrs.sort()  # DER SET OF 按编码字节排序
        attrs_body = b"".join(attrs)
        signed_attrs = der_tlv(0xA0, attrs_body)
        to_sign = der_tlv(0x31, attrs_body)
    else:
        signed_attrs = b""
        to_sign = sf_bytes
    signature = sign_pkcs1(to_sign, SHA256)
    if tamper:
        signature = signature[:-1] + bytes([signature[-1] ^ 0x01])

    signer_info = der_seq(
        der_int(1),
        der_seq(name_der(), der_int(CERT_SERIAL)),
        alg_id(OID_SHA256),
        signed_attrs,
        alg_id(OID_RSA_ENCRYPTION),
        der_octets(signature),
    )
    encap = der_seq(
        der_oid(OID_DATA),
        der_tlv(0xA0, der_octets(sf_bytes)),
    )
    signed_data = der_seq(
        der_int(1),
        der_set(alg_id(OID_SHA256)),
        encap,
        der_tlv(0xA0, CERT_DER),
        der_set(signer_info),
    )
    return der_seq(der_oid(OID_SIGNED_DATA), der_tlv(0xA0, signed_data))


def make_v1(with_attrs: bool, tamper: bool = False) -> bytes:
    manifest = build_manifest_mf(build_manifest_xml_digest_b64(), with_created_by=with_attrs)
    sf = build_sf(manifest, with_created_by=with_attrs)
    cms = build_cms(sf, with_attrs=with_attrs, tamper=tamper)
    return zip_build(
        [
            ("AndroidManifest.xml", MANIFEST_XML),
            ("META-INF/MANIFEST.MF", manifest),
            ("META-INF/TEST.SF", sf),
            ("META-INF/TEST.RSA", cms),
        ]
    )


# ---------------------------------------------------------------------------
# v1 + v2 + v3 组合签名文件样本（fx-multidex-v1v2v3.apk）
# ---------------------------------------------------------------------------

# 最小合法空 resources.arsc（40 B）：RES_TABLE_TYPE(type=0x0002, header=12, size=40,
# package_count=0) + 空全局字符串池(type=0x0001, header=28, size=28, count=0)。
# 与 base.apk 中登记的 40 B 空资源表同构，保证 resource_table() 完整展开成功且 0 包。
ARSC_EMPTY = bytes.fromhex(
    "02000c00280000000000000001001c001c0000000000000000000000000100001c00000000000000"
)
DEX_A = b"dex\n035\x00" + b"\x11" * 32
DEX_B = b"dex\n035\x00" + b"\x22" * 32


def zip_entries_region(entries):
    """构造 stored ZIP 的条目区 + 中央目录；数据区按 4 字节对齐（zipalign 口径）。

    返回 (local_region, central_directory, entry_count)。
    """
    out = bytearray()
    cd = bytearray()
    for name, data in entries:
        nb = name.encode()
        crc = zlib.crc32(data) & 0xFFFFFFFF
        local_off = len(out)
        extra_len = (-(local_off + 30 + len(nb))) % 4
        extra = b"\x00" * extra_len
        out += struct.pack(
            "<IHHHHHIIIHH",
            0x04034B50, 20, 0, 0, DOS_TIME, DOS_DATE, crc, len(data), len(data),
            len(nb), extra_len,
        )
        out += nb + extra + data
        cd += struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50, 20, 20, 0, 0, DOS_TIME, DOS_DATE, crc, len(data), len(data),
            len(nb), extra_len, 0, 0, 0, 0, local_off,
        )
        cd += nb + extra
    return bytes(out), bytes(cd), len(entries)


def eocd_bytes(entry_count: int, cd_size: int, cd_off: int) -> bytes:
    return struct.pack(
        "<IHHHHIIH", 0x06054B50, 0, 0, entry_count, entry_count, cd_size, cd_off, 0
    )


def _append_chunks(buf: bytes, chunks: list[bytes], hash_alg) -> None:
    chunk_size = 1048576
    pos = 0
    while pos < len(buf):
        chunks.append(chunk_digest(buf[pos : pos + chunk_size], hash_alg))
        pos += chunk_size


def combined_content_digest(
    local_region: bytes,
    central_directory: bytes,
    entry_count: int,
    block_off: int,
    hash_alg,
) -> bytes:
    """AOSP 三区段内容摘要：条目区 / 中央目录 / 改写 cd_off 的 EOCD。"""
    chunks: list[bytes] = []
    _append_chunks(local_region, chunks, hash_alg)
    _append_chunks(central_directory, chunks, hash_alg)
    eocd = bytearray(eocd_bytes(entry_count, len(central_directory), block_off))
    chunks.append(chunk_digest(bytes(eocd), hash_alg))
    outer = b"\x5a" + struct.pack("<I", len(chunks)) + b"".join(chunks)
    h = hashlib.new(hash_alg().name)
    h.update(outer)
    return h.digest()


def build_signing_block(pairs) -> bytes:
    body = b"".join(struct.pack("<Q", len(value) + 4) + u32(scheme_id) + value for scheme_id, value in pairs)
    block_size = len(body) + 24
    return (
        struct.pack("<Q", block_size)
        + body
        + struct.pack("<Q", block_size)
        + APK_SIG_BLOCK_MAGIC
    )


def make_combined_v1v2v3() -> bytes:
    content_entries = [
        ("AndroidManifest.xml", MANIFEST_XML),
        ("resources.arsc", ARSC_EMPTY),
        ("classes.dex", DEX_A),
        ("classes2.dex", DEX_B),
    ]
    manifest_lines = ["Manifest-Version: 1.0\r\n", "Created-By: fx-combined\r\n", "\r\n"]
    for name, data in content_entries:
        b64 = base64.b64encode(hashlib.sha256(data).digest()).decode()
        manifest_lines += [
            "Name: " + name + "\r\n",
            "SHA-256-Digest: " + b64 + "\r\n",
            "\r\n",
        ]
    manifest = "".join(manifest_lines).encode()
    sf = build_sf(manifest, with_created_by=True)
    cms = build_cms(sf, with_attrs=True, tamper=False)
    entries = content_entries + [
        ("META-INF/MANIFEST.MF", manifest),
        ("META-INF/FXKEY.SF", sf),
        ("META-INF/FXKEY.RSA", cms),
    ]
    local_region, central_directory, entry_count = zip_entries_region(entries)
    block_off = len(local_region)
    digest = combined_content_digest(
        local_region, central_directory, entry_count, block_off, SHA256
    )
    signed_data = build_signed_data(digest, ALG_PKCS1_SHA256)
    v2_value = build_value_from_signed_data(
        signed_data, ALG_PKCS1_SHA256, sign_pkcs1(signed_data, SHA256)
    )
    v3_value = build_value_from_signed_data(
        signed_data, ALG_PKCS1_SHA256, sign_pkcs1(signed_data, SHA256), sdk=(24, 34)
    )
    block = build_signing_block([(SIG_ID_V2, v2_value), (SIG_ID_V3, v3_value)])
    eocd = eocd_bytes(entry_count, len(central_directory), block_off + len(block))
    return local_region + block + central_directory + eocd


# ---------------------------------------------------------------------------
# 全部样本
# ---------------------------------------------------------------------------

# 应作为独立文件入库的样本（tests/fixtures/<name>.apk）。
FILE_FIXTURES = {
    "fx-multidex-v1v2v3": make_combined_v1v2v3(),
}

# inline 样本（verify_wbtest.mbt 内嵌，不入库为独立二进制）。
INLINE_FIXTURES = {
    "fixture_apk_v2_ok": make_v2(ALG_PKCS1_SHA256),
    "fixture_apk_v2_bad": make_v2(ALG_PKCS1_SHA256, tamper=True),
    "fixture_apk_v2_pss256": make_v2(ALG_PSS_SHA256, hash_alg=SHA256, pss=True),
    "fixture_apk_v2_pss512": make_v2(ALG_PSS_SHA512, hash_alg=SHA512, pss=True),
    "fixture_apk_v2_sha512": make_v2(ALG_PKCS1_SHA512, hash_alg=SHA512),
    "fixture_apk_v3_ok": make_v3(SIG_ID_V3),
    "fixture_apk_v31_ok": make_v3(SIG_ID_V31),
    "fixture_apk_ecdsa": make_ecdsa(),
    "fixture_apk_v1_ok": make_v1(with_attrs=True),
    "fixture_apk_v1_bad": make_v1(with_attrs=True, tamper=True),
    "fixture_apk_v1_noattr": make_v1(with_attrs=False),
}


def generate() -> dict[str, bytes]:
    """inline 样本（保持历史接口名，供 --check verify_wbtest.mbt 使用）。"""
    return dict(INLINE_FIXTURES)


def generate_file_fixtures() -> dict[str, bytes]:
    """应入库的独立文件样本。"""
    return dict(FILE_FIXTURES)


# ---------------------------------------------------------------------------
# inline 校验 / 输出
# ---------------------------------------------------------------------------

INLINE_RE = re.compile(
    r'fn\s+(fixture_apk_[a-z0-9_]+)\s*\(\s*\)\s*->\s*Bytes\s*\{\s*bytes_from_hex\(\s*"([0-9a-fA-F]+)"',
    re.S,
)


def check_inline(path: Path, fixtures: dict[str, bytes]) -> int:
    text = path.read_text(encoding="utf-8")
    found = {m.group(1): bytes.fromhex(m.group(2)) for m in INLINE_RE.finditer(text)}
    bad = 0
    for name, data in fixtures.items():
        if name not in found:
            print(f"MISSING inline: {name}")
            bad += 1
        elif found[name] != data:
            print(
                f"MISMATCH inline: {name} "
                f"(inline {len(found[name])} B, generated {len(data)} B)"
            )
            bad += 1
        else:
            print(f"OK inline: {name} ({len(data)} B)")
    extra = set(found) - set(fixtures)
    for name in sorted(extra):
        print(f"EXTRA inline (not generated): {name}")
        bad += 1
    return 0 if bad == 0 else 1


def fixture_dir() -> Path:
    return Path(__file__).resolve().parent


def write_file_fixtures(out_dir: Path) -> int:
    out_dir.mkdir(parents=True, exist_ok=True)
    for name, data in generate_file_fixtures().items():
        target = out_dir / (name + ".apk")
        target.write_bytes(data)
        print(f"wrote {target} ({len(data)} B sha256={hashlib.sha256(data).hexdigest()})")
    return 0


def check_file_fixtures(out_dir: Path) -> int:
    bad = 0
    for name, data in generate_file_fixtures().items():
        target = out_dir / (name + ".apk")
        if not target.is_file():
            print(f"MISSING file fixture: {target}")
            bad += 1
            continue
        on_disk = target.read_bytes()
        if on_disk != data:
            print(
                f"MISMATCH file fixture: {target} "
                f"(on disk {len(on_disk)} B, generated {len(data)} B)"
            )
            bad += 1
        else:
            print(f"OK file fixture: {target.name} ({len(data)} B)")
    return 0 if bad == 0 else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", type=Path, help="校验该 .mbt 中的 inline 十六进制")
    parser.add_argument("--emit-hex", action="store_true", help="输出 JSON 十六进制（inline 样本）")
    parser.add_argument("--out", type=Path, help="将全部样本写入该目录（人工检查，不入库）")
    parser.add_argument(
        "--write-file-fixtures",
        nargs="?",
        const=fixture_dir(),
        type=Path,
        help="把应入库的文件样本写到指定目录（默认 tests/fixtures/）",
    )
    parser.add_argument(
        "--check-file-fixtures",
        nargs="?",
        const=fixture_dir(),
        type=Path,
        help="校验文件样本与生成结果逐字节一致（默认 tests/fixtures/）",
    )
    parser.add_argument("--sha256", action="store_true", help="输出 SHA-256 表")
    args = parser.parse_args()

    fixtures = generate()
    file_fixtures = generate_file_fixtures()

    if args.check:
        return check_inline(args.check, fixtures)
    if args.write_file_fixtures is not None:
        return write_file_fixtures(args.write_file_fixtures)
    if args.check_file_fixtures is not None:
        return check_file_fixtures(args.check_file_fixtures)
    if args.emit_hex:
        print(json.dumps({k: v.hex() for k, v in fixtures.items()}, indent=2))
        return 0
    if args.out:
        args.out.mkdir(parents=True, exist_ok=True)
        for name, data in fixtures.items():
            (args.out / f"{name}.apk").write_bytes(data)
            print(f"wrote {args.out / (name + '.apk')}")
        for name, data in file_fixtures.items():
            (args.out / f"{name}.apk").write_bytes(data)
            print(f"wrote {args.out / (name + '.apk')}")
        return 0
    if args.sha256:
        for name, data in fixtures.items():
            print(f"| `{name}` (inline) | `{hashlib.sha256(data).hexdigest()}` | {len(data)} |")
        for name, data in file_fixtures.items():
            print(f"| `{name}.apk` (file) | `{hashlib.sha256(data).hexdigest()}` | {len(data)} |")
        return 0

    # 默认：自检，输出概要。
    for name, data in fixtures.items():
        print(f"{name}: {len(data)} B sha256={hashlib.sha256(data).hexdigest()}")
    for name, data in file_fixtures.items():
        print(f"{name}.apk: {len(data)} B sha256={hashlib.sha256(data).hexdigest()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
