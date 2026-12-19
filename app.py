#!/usr/bin/env python3
"""Standalone Free Fire guest/info/like API for Vercel.

Original implementation based on the protocol behaviour already proven in
this workspace.  It deliberately has no bundled account credential and does
not call any third-party JWT service: every token is minted directly with
Garena by this process.

Important honesty note: moving the process to Vercel changes the egress IP,
but it does not guarantee that Garena will accept the requests.  Garena may
still apply anti-bot/rate-limit controls, and a LikeProfile HTTP 200 does not
prove that the visible like count increased.  The /like endpoint therefore
reports the measured before/after counts.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import random
import re
import secrets
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Optional

import requests
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from flask import Flask, jsonify, request
from flask_cors import CORS


app = Flask(__name__)
CORS(app)
app.json.sort_keys = False

# ---------------------------------------------------------------------------
# Protocol constants
# ---------------------------------------------------------------------------

# Garena application constants shared by the game client.  These are not a
# user credential; no guest UID/password is bundled with this project.
GOP_CLIENT_ID = 100067
GOP_CLIENT_SECRET = "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"
GOP_BASE = "https://ffmconnect.live.gop.garenanow.com"
GOP_GRANT_PATH = "/api/v2/oauth/guest/token:grant"
REGISTER_URL = "https://100067.connect.garena.com/api/v2/oauth/guest:register"
LEGACY_GRANT_URL = "https://100067.connect.garena.com/oauth/guest/token/grant"
NEWBIE_URL = "https://loginbp.ppmainecoonghj.com/ChooseNewbieChoice"
DATADOME_URL = "https://api-sdk.datadome.co/sdk/"
DATADOME_KEY = "AE3F04AD3F0D3A462481A337485081"
DATADOME_UA = "okhttp/4.12.0"

SIGNATURE_MD5 = "7428b253defc164018c604a1ebbfebdf"
HOT_UPDATE_URLS = (
    "https://dl.gmc.freefiremobile.com/live/ABHotUpdates/|"
    "https://core-gmc.freefiremobile.com/live/ABHotUpdates/|"
    "211c933168f55902c7dfbfd8c4e2957d"
)
CLIENT_HASH = "1.3fb8adbf45f44ce9"
LOGIN_TOKEN_BLOB = (
    "KqsHTyb7yHjsAiyNWUUZa0DSOD6U0AhDQ76smAo1WeHHHpSmJ8KMRyRrxb2ttg"
    "JqO9YOqO/K6AORAvDMAX/qBS8+JahIkrM7kHfzlfULbgRAoZ9r"
)
FIELD_102_HEX = "445d431505540e5533"
DEFAULT_CITY = "Dhaka"
DEFAULT_ASN = "14466"
BD_IP = "103.109.214.211"
LIKE_UA = "Dalvik/2.1.0 (Linux; U; Android 9; ASUS_Z01QD Build/PI)"
LOGIN_UA = "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)"
MSDK_VERSION = "4.0.44"
MSDK_BUILD = "2019118525"

# V1 (OB56 full fingerprint) is attempted first: V2 (OB55) returned
# HAProxy HTTP 503 three times live, so it is now the last resort.
VARIANTS = {
    "V2": {
        "ob": "OB55",
        "app_version": "1.132.13",
        "client_version_code": "2019121229",
        "aes_key": b"Yg&tc%DEuh6%Zc^8",
        "aes_iv": b"6oyZDr22E3ychjM%",
        "ga_sv": "1789535859",
    },
    "V1": {
        "ob": "OB56",
        "app_version": "1.135.3",
        "client_version_code": "2019121489",
        "aes_key": b"4>!?DMF*4U+:T$.4",
        "aes_iv": b"tru1*eN!tIC.b}j~",
        "ga_sv": None,  # dynamic timestamp, as in the Laravel OB56 port
    },
    # V3 is the reference OB56 local flow: form grant -> MajorRegister ->
    # minimal 8-field MajorLogin.  It shares V1's OB56 crypto/headers.
    "V3": {
        "ob": "OB56",
        "app_version": "1.135.3",
        "client_version_code": "2019121489",
        "aes_key": b"4>!?DMF*4U+:T$.4",
        "aes_iv": b"tru1*eN!tIC.b}j~",
        "ga_sv": None,
    },
}
VARIANT_ORDER = ("V1", "V3", "V2")

CLUSTERS = {
    "GLOBAL_BP": {
        "login": "https://loginbp.ppmainecoonghj.com",
        "gateway": "https://clientbp.ppmainecoonghj.com",
        "regions": ["BD", "PK", "SG", "ME", "ID", "VN", "TH", "TW",
                    "EU", "EUROPE", "RU", "GLOBAL"],
    },
    "IND": {
        "login": "https://loginbp.ppmainecoonghj.com",
        "gateway": "https://client.ind.freefiremobile.com",
        "regions": ["IND", "INDIA"],
    },
    "AMERICAS": {
        "login": "https://loginbp.ppmainecoonghj.com",
        "gateway": "https://client.us.freefiremobile.com",
        "regions": ["BR", "US", "NA", "SAC"],
    },
}
REGION_TO_CLUSTER = {
    region: name for name, cluster in CLUSTERS.items() for region in cluster["regions"]
}
KNOWN_REGIONS = set(REGION_TO_CLUSTER)

ATTEMPT_DELAY_SECONDS = 0.35
RETRY_503_DELAY_SECONDS = 3.0
LIKE_POLL_DELAY_SECONDS = 2.0
LIKE_POLL_ATTEMPTS = 3
INFO_CACHE_SECONDS = 15 * 60
REQUEST_TIMEOUT = 15

# MajorRegister field 22 protocol blob from the proven guest generator.
MAJOR_REGISTER_FIELD_22_HEX = (
    "474752450101010062020000a78910bd098e3ff2e4345d59a31db114ea088f37e32e65"
    "212ff96621793d9eb78720d0bf2ac95176569765247ada5eb01376b3b9931794a4946"
    "d76ef8890779f3f2129317e6e1cb2fdcf7b06247cea343b8d4f167eff85a2e1dfe99"
    "b4583a7e1a155dbe7f7f85cff3b223eb77222ec1228f3ee1ef6ce7f8ca24b00a554"
    "e497328812f8df74c82d519ae3e3ceab436eb145e8a517089a7cef6a4efb22214b2"
    "a4b19989b74807584afe5e52825e7ac60e19a596a9bf02d961de6a0ed2515ec6023"
    "fdb7684d9464b97b21c527ce61b6bee4ef30d20a1fa33a996952d44d44e44f2f86c"
    "768aaf2a7808ad60f91048dca0207961ba7c2555c48341b30190debc775edb2cee24"
    "4cf51fca3760ce4388be2db45e80b813b5beb9c784007b7762d7a1e428affc8a3a4"
    "cd76cbaef648a274297fde33233dccd3f272cb77f39a1affe0365a24954111f768f72"
    "0e77535af024bea2b2726c3bac992374755c3deacf09235e6865d456e651680d115a"
    "751a797225eaacdf9a513cf104526e1a32e5296e111a33ae581a63850837921df848"
    "9adfd41ea895b7cf3f5b2e45d538a6e4f032f590ccbb7daf5fa9c50adadee0799661"
    "4c3f957bda349e6c484fdf55970d1943ad7955a76671298b6d98b636b69ebde6bc94"
    "dbd93ac3393a6ae230130445b2d744189167854a5617be2393e7d8fbb5719a1b4754"
    "1ba466167e3e05a6c244f1301ee2035acf94dffc8adbde747d5cd85e35ead3acc372"
    "a59c4220e54bf63f9d80485f3de2518495c1d0f78c911d2da595911fd2a1989cf17"
    "cf3ded5f6c92dea64d675c555c11df92d6c517ca5d0d61a8962f43f76ec7e87596c"
    "8325ebf9ab0f8e6d2eca33c511ceac6980906ebd68c478665591dcecf788ec6ef34c"
    "fbe3fcc279c6147c5bf91cd43cdc9704236"
)
# MajorRegister field 22 blob used by the reference OB56 local (V3) flow.
MAJOR_REGISTER_V3_FIELD_22_HEX = (
    "4747524501010100620200001052aa0d669c6a368f08338060d2ee0690053af84a41edcd3558"
    "556ec10f24f46c93ac64ca41a16732c46a2cb071246a79b8929032f9e1b6f4ef331bd53cabf2"
    "9b09b97349a46e9863c0314e1a0d80819fef8aabf03876b3d037db354a7ccb5c1bce96411fb3"
    "753f6f50e44c69c4ed617fa30efb8ffc0517ff2f636739be1f304d999cfd6fd48bf694541997"
    "94c3dc88f55a4bdbd66534d5a061359cdfd1fb680cd37918df9fdb3cf7d80067b0a3506c9006"
    "3cf62b2ccec11e23913a2fd7c4ef091331967bb518a5ad1e551146b90821be800883abadde39"
    "d6c80a5d798611466c748f075481806c5842ce45e6bd4e3368ec08fe2ec41ceb880cd86249eb"
    "71693f79f0bccf9e590c3fae12519fe08c7a1905d0927690109e0df28574bb14847225db1a59"
    "230e6662ed7730e15ff9a6c815cb41b420edeada735a4b03e181037c37c2c850257311df2f07"
    "b0a56e759372cbd0268e3f13a292ee4373e38ab5096e0342a5e0d7fec6da2bbc265d74baadd2"
    "b24ee4f74862f82c21d6694bac53f8ce80312a30068a6276a641c19b11d0305c6fe2f531ac7d"
    "e578b29f543697f5c73663e6f23aa15277b6122dcd4d4171e38f9ac0b173f39c58416a16c5c1"
    "f4a35acd065ce78f449cf538a249339e763272d458e4ed86c976591a9c066b3a37111e44091e"
    "b6b5a795249f3e5145db022a6055f2cc675936391312f688f89627845df222a91156555225be"
    "36f9714a0ba50246d0f003bda3c9c1292ab73b4f79635ddd023218eda93a302d79e023404c14"
    "396544a930b98ed54771aca7fec10d095587685b473e81a9619764fad9256529dcd6e911f4f4"
    "629612287d4ee3ec5389f6ec4ec020b0e2aac017232a9197be9e46239ce690fe5d4872b2e98e"
    "651510c971667f3aca8b59f3e9d50e43"
)

_XOR_KEY = bytes([
    0x30, 0x30, 0x30, 0x32, 0x30, 0x31, 0x37, 0x30,
    0x30, 0x30, 0x30, 0x30, 0x32, 0x30, 0x31, 0x37,
    0x30, 0x30, 0x30, 0x30, 0x30, 0x32, 0x30, 0x31,
    0x37, 0x30, 0x30, 0x30, 0x30, 0x30, 0x32, 0x30,
])


class ProtocolError(RuntimeError):
    """A Garena/protocol failure safe to show to the API caller."""

    status_code = 502


class AntiBotError(ProtocolError):
    status_code = 503


class RateLimitError(ProtocolError):
    status_code = 429


class AccountNotFoundError(ProtocolError):
    """MajorLogin says the game account does not exist yet (404 body)."""


# ---------------------------------------------------------------------------
# Protobuf wire helpers
# ---------------------------------------------------------------------------

def enc_varint(value: int) -> bytes:
    if value < 0:
        value &= (1 << 64) - 1
    out = bytearray()
    while value > 0x7F:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value & 0x7F)
    return bytes(out)


def dec_varint(data: bytes, offset: int, end: Optional[int] = None) -> tuple[int, int]:
    limit = len(data) if end is None else end
    result = shift = 0
    index = offset
    while True:
        if index >= limit:
            raise ValueError("truncated varint")
        byte = data[index]
        index += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, index
        shift += 7
        if shift >= 70:
            raise ValueError("varint too long")


def enc_msg(fields: dict[int, Any]) -> bytes:
    parts = []
    for field_no in sorted(fields):
        value = fields[field_no]
        if value is None:
            continue
        if isinstance(value, int):
            parts.append(enc_varint(field_no << 3) + enc_varint(value))
        elif isinstance(value, str):
            raw = value.encode()
            parts.append(enc_varint((field_no << 3) | 2) + enc_varint(len(raw)) + raw)
        elif isinstance(value, (bytes, bytearray)):
            raw = bytes(value)
            parts.append(enc_varint((field_no << 3) | 2) + enc_varint(len(raw)) + raw)
        else:
            raise TypeError(f"field {field_no}: {type(value)}")
    return b"".join(parts)


def dec_msg(data: bytes, offset: int = 0, end: Optional[int] = None,
            lenient: bool = False) -> dict[int, tuple[int, Any]]:
    limit = len(data) if end is None else end
    index = offset
    out: dict[int, tuple[int, Any]] = {}
    while index < limit:
        try:
            tag, index = dec_varint(data, index, limit)
            wire_type, field_no = tag & 7, tag >> 3
            if field_no <= 0:
                raise ValueError("bad field")
            if wire_type == 0:
                value, index = dec_varint(data, index, limit)
                out[field_no] = (0, value)
            elif wire_type == 1:
                if index + 8 > limit:
                    raise ValueError("truncated fixed64")
                out[field_no] = (1, data[index:index + 8])
                index += 8
            elif wire_type == 2:
                length, index = dec_varint(data, index, limit)
                if length < 0 or index + length > limit:
                    raise ValueError("truncated length-delimited")
                out[field_no] = (2, data[index:index + length])
                index += length
            elif wire_type == 5:
                if index + 4 > limit:
                    raise ValueError("truncated fixed32")
                out[field_no] = (5, data[index:index + 4])
                index += 4
            else:
                raise ValueError(f"wire {wire_type}")
        except ValueError:
            if lenient:
                break
            raise
    return out


# ---------------------------------------------------------------------------
# Crypto / JWT helpers
# ---------------------------------------------------------------------------

def aes_encrypt(plain: bytes, variant: str = "V2") -> bytes:
    cfg = VARIANTS[variant]
    return AES.new(cfg["aes_key"], AES.MODE_CBC, cfg["aes_iv"]).encrypt(
        pad(plain, AES.block_size)
    )


def aes_decrypt(ciphertext: bytes, variant: str = "V2") -> bytes:
    cfg = VARIANTS[variant]
    return unpad(
        AES.new(cfg["aes_key"], AES.MODE_CBC, cfg["aes_iv"]).decrypt(ciphertext),
        AES.block_size,
    )


def sign_gop(payload: bytes) -> str:
    return hmac.new(
        GOP_CLIENT_SECRET.encode(), payload, hashlib.sha256
    ).hexdigest()


def jwt_payload(token: str) -> dict[str, Any]:
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return {}
        segment = parts[1] + "=" * (-len(parts[1]) % 4)
        decoded = json.loads(base64.urlsafe_b64decode(segment.encode()).decode())
        return decoded if isinstance(decoded, dict) else {}
    except Exception:
        return {}


def cluster_for(region: str) -> dict[str, Any]:
    return CLUSTERS[REGION_TO_CLUSTER.get((region or "GLOBAL").upper(), "GLOBAL_BP")]


def normalise_region(region: Optional[str]) -> str:
    value = str(region or "BD").strip().upper()
    return value if value in KNOWN_REGIONS else "BD"


def is_antibot_body(body: bytes) -> bool:
    if not body:
        return False
    lower = body.lower()
    return any(word in lower for word in (b"protection", b"bypass", b"datadome"))


def _mask_preview_text(text: str, secrets: tuple[str, ...] = ()) -> str:
    for secret in secrets:
        if secret:
            text = text.replace(secret, "***")
    # Generic masking for credential-looking JSON/form values in previews.
    text = re.sub(
        r'("(?:access_token|password|pass|open_id)"\s*:\s*")[^"]*(")',
        r"\1***\2", text,
    )
    text = re.sub(
        r"((?:access_token|password|pass|open_id)=)[^&\s\"']+",
        r"\1***", text,
    )
    return text


def body_preview(body: bytes, secrets: tuple[str, ...] = ()) -> str:
    """Readable preview: printable text, else extracted ASCII strings + hex.

    Binary Garena error bodies often embed a JSON fragment (e.g.
    {"type":"access_found","access_code":"access_token"}) — surfacing the
    printable strings makes the actual error readable in a screenshot.
    """
    raw = body or b""
    if not raw:
        return "(empty)"
    head = raw[:240]
    printable = sum(1 for byte in head if byte in (9, 10, 13) or 32 <= byte <= 126)
    if printable / len(head) >= 0.85:
        return _mask_preview_text(head[:160].decode(errors="replace"), secrets)
    strings = [
        match.decode("ascii", errors="ignore")
        for match in re.findall(rb"[\x20-\x7e]{4,}", raw)
    ]
    strings_text = _mask_preview_text(" ".join(strings)[:220], secrets)
    hex_head = raw[:48].hex()
    if strings_text.strip():
        return f'strings: "{strings_text}" | hex:{hex_head}'
    return "hex:" + raw[:120].hex()


def _diagnostic(stage: str, response: Any, variant: Optional[str] = None,
                grant: Optional[str] = None,
                secrets: tuple[str, ...] = ()) -> str:
    body = getattr(response, "content", b"") or b""
    parts = [f"{stage} HTTP {response.status_code}", f"{len(body)} bytes"]
    if variant:
        parts.append(f"variant {variant}")
    if grant:
        parts.append(f"grant {grant}")
    return ", ".join(parts) + f" — body: {body_preview(body, secrets)}"


def _grant_diag(stage: str, response: Any, data: Optional[dict[str, Any]]) -> str:
    """One-line grant/register outcome for the error chain (no secret values)."""
    body = getattr(response, "content", b"") or b""
    data = data or {}
    has_token = "yes" if data.get("access_token") else "no"
    has_open = "yes" if data.get("open_id") else "no"
    has_uid = "yes" if data.get("uid") else "no"
    return (
        f"{stage} HTTP {response.status_code}, {len(body)} bytes, "
        f"has_token={has_token}, has_open_id={has_open}, has_uid={has_uid}"
    )


def check_response(response: Any, stage: str, variant: Optional[str] = None,
                   grant: Optional[str] = None,
                   secrets: tuple[str, ...] = ()) -> None:
    body = getattr(response, "content", b"") or b""
    if is_antibot_body(body):
        raise AntiBotError(
            "Garena anti-bot protection এই সার্ভারের IP থেকে request আটকেছে — "
            "কিছুক্ষণ পর আবার চেষ্টা করুন; Vercel IP-তেও block হতে পারে, guarantee নেই। "
            f"[{_diagnostic(stage, response, variant, grant, secrets)}]"
        )
    if response.status_code == 429:
        raise RateLimitError(
            f"{stage} rate limit (HTTP 429) — কিছুক্ষণ অপেক্ষা করে আবার চেষ্টা করুন। "
            f"[{_diagnostic(stage, response, variant, grant, secrets)}]"
        )


# ---------------------------------------------------------------------------
# Fingerprint and headers
# ---------------------------------------------------------------------------

_DEVICE_MODELS = (
    "Samsung SM-S928B", "Xiaomi 2409BRN2CY", "OnePlus CPH2581",
    "Google Pixel 8 Pro", "Samsung SM-A546B",
)
_DEVICE_GPUS = (
    ("Mali-G715 MC11", "OpenGL ES 3.2 v1.r38p1"),
    ("Adreno (TM) 750", "OpenGL ES 3.2 V@0615.0"),
)
_CARRIERS = ("Grameenphone", "Robi", "Jio", "Airtel", "Vodafone")


def majorlogin_fields(uid: str, open_id: str, access_token: str, region: str,
                      variant: str = "V2", timestamp: Optional[str] = None) -> dict[int, Any]:
    """Full deterministic fingerprint; V2 matches ff_like_v2.py exactly.

    V3 is the reference OB56 minimal 8-field payload.
    """
    cfg = VARIANTS[variant]
    if variant == "V3":
        return {
            7: cfg["app_version"],
            22: str(open_id),
            23: "4",
            29: str(access_token),
            57: SIGNATURE_MD5,
            83: cfg["client_version_code"],
            93: "android",
            99: "4",
        }
    seed = hashlib.sha256(f"ff-device-fp:{uid}".encode()).digest()
    rng = random.Random(seed)
    model = rng.choice(_DEVICE_MODELS)
    gpu, gl = rng.choice(_DEVICE_GPUS)
    carrier = rng.choice(_CARRIERS)
    hex12 = "".join(rng.choice("0123456789abcdef") for _ in range(12)).upper()
    gaid = str(uuid.UUID(int=rng.getrandbits(128), version=4))
    dir_hash = "".join(rng.choice("0123456789abcdef") for _ in range(10))
    sig_hash = "".join(rng.choice("0123456789abcdef") for _ in range(32))
    ip = f"103.108.140.{rng.randint(10, 250)}"
    reg = normalise_region(region)
    ts = timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    return {
        3: ts, 4: "free fire", 5: "1", 7: cfg["app_version"],
        8: f"Android OS 14 / API-34 ({hex12})", 9: "Handheld", 10: carrier,
        11: "CarrierDataNetwork", 12: "2400", 13: "1080", 14: "440",
        15: "ARM64 FP ASIMD AES | 2000 | 8", 16: "8000", 17: gpu, 18: gl,
        19: f"Google|{gaid}", 20: ip, 21: "en", 22: str(open_id),
        23: "4", 24: "Handheld", 25: model, 26: reg,
        29: str(access_token), 30: "1", 41: carrier, 42: "4G",
        57: SIGNATURE_MD5, 60: "109278", 61: "55402", 62: "868",
        64: "55927", 65: "109278", 66: "55927", 67: "109278", 73: "2",
        74: f"/data/app/~~{dir_hash}==/com.dts.freefireth/lib/arm64",
        76: "1",
        77: f"{sig_hash}|/data/app/~~{dir_hash}==/com.dts.freefireth/base.apk",
        78: "3", 79: "2", 81: "64", 83: cfg["client_version_code"],
        85: "3", 86: "OpenGLES2", 87: "8191", 88: "4",
        90: DEFAULT_CITY, 91: DEFAULT_CITY, 92: DEFAULT_ASN,
        93: "android", 94: LOGIN_TOKEN_BLOB, 95: "111207",
        96: '{"cur_rate":[60,90,120],"support_etc2":false}',
        97: "1", 98: "1", 99: "4", 100: "4",
        102: bytes.fromhex(FIELD_102_HEX), 103: "1", 104: "52837",
        105: "1", 106: HOT_UPDATE_URLS, 107: CLIENT_HASH,
    }


def majorlogin_payload(uid: str, open_id: str, access_token: str, region: str,
                       variant: str = "V2", timestamp: Optional[str] = None) -> bytes:
    return aes_encrypt(
        enc_msg(majorlogin_fields(uid, open_id, access_token, region, variant, timestamp)),
        variant,
    )


def _with_cookie(headers: dict[str, str], cookie: Optional[str]) -> dict[str, str]:
    if cookie:
        headers = dict(headers)
        headers["Cookie"] = f"datadome={cookie}"
    return headers


def login_headers(variant: str = "V2", cookie: Optional[str] = None) -> dict[str, str]:
    cfg = VARIANTS[variant]
    if variant == "V2":
        headers = {
            "User-Agent": LOGIN_UA,
            "Connection": "Keep-Alive",
            "Accept-Encoding": "gzip",
            "Content-Type": "application/x-www-form-urlencoded",
            "X-Unity-Version": "2018.4.12f1",
            "X-GA-SV": cfg["ga_sv"],
            "X-GA": "v1 1",
            "ReleaseVersion": cfg["ob"],
            "Authorization": "Bearer",
        }
    else:
        headers = {
            "User-Agent": LOGIN_UA,
            "Accept": "*/*",
            "Accept-Encoding": "deflate, gzip",
            "Authorization": "Bearer",
            "X-GA": "v1 1",
            "X-GA-SV": str(int(time.time())),
            "X-Forwarded-For": BD_IP,
            "X-Real-IP": BD_IP,
            "ReleaseVersion": cfg["ob"],
            "Content-Type": "application/x-www-form-urlencoded",
            "X-Unity-Version": "2018.4.12f1",
            "Host": "loginbp.ppmainecoonghj.com",
            "PlAy_VeR": cfg["app_version"],
            "Ob_VeR": cfg["ob"],
        }
    return _with_cookie(headers, cookie)


def like_headers(token: str, variant: str = "V2") -> dict[str, str]:
    return {
        "User-Agent": LIKE_UA,
        "Connection": "Keep-Alive",
        "Accept-Encoding": "gzip",
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Unity-Version": "2018.4.11f1",
        "X-GA": "v1 1",
        "ReleaseVersion": VARIANTS[variant]["ob"],
        "Authorization": f"Bearer {token}",
    }


def profile_headers(token: str, variant: str = "V2",
                    gateway_host: str = "clientbp.ppmainecoonghj.com") -> dict[str, str]:
    if variant == "V2":
        return like_headers(token, variant)
    return {
        "User-Agent": LOGIN_UA,
        "Accept": "*/*",
        "Accept-Encoding": "deflate, gzip",
        "Authorization": f"Bearer {token}",
        "X-Forwarded-For": BD_IP,
        "X-Real-IP": BD_IP,
        "Content-Type": "application/x-www-form-urlencoded",
        "ReleaseVersion": VARIANTS[variant]["ob"],
        "X-GA": "v1 1",
        "X-GA-SV": str(int(time.time())),
        "X-Unity-Version": "2018.4.12f1",
        "Host": gateway_host,
    }


def like_payload(target_uid: str | int, region: str, variant: str = "V2") -> bytes:
    return aes_encrypt(
        enc_msg({1: int(target_uid), 2: normalise_region(region)}), variant
    )


def profile_payload(target_uid: str | int, variant: str = "V2") -> bytes:
    fields = {1: int(target_uid), 2: 1} if variant == "V2" else {1: int(target_uid)}
    return aes_encrypt(enc_msg(fields), variant)


# ---------------------------------------------------------------------------
# Response parsing
# ---------------------------------------------------------------------------

_JWT_RE = re.compile(rb"eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+")


def _parsed_login(fields: dict[int, tuple[int, Any]], token: str) -> dict[str, Any]:
    claims = jwt_payload(token)
    try:
        exp = int(claims.get("exp", 0))
    except (TypeError, ValueError):
        exp = 0
    if exp <= 0:
        return {}
    account_id = 0
    if fields.get(1, (None, None))[0] == 0:
        account_id = int(fields[1][1])
    elif claims.get("account_id") is not None:
        try:
            account_id = int(claims["account_id"])
        except (TypeError, ValueError):
            account_id = 0
    region = ""
    if fields.get(2, (None, None))[0] == 2:
        region = fields[2][1].decode(errors="ignore").strip().upper()
    if not region:
        region = str(claims.get("lock_region") or claims.get("noti_region") or "").upper()
    server_url = ""
    if fields.get(10, (None, None))[0] == 2:
        server_url = fields[10][1].decode(errors="ignore").strip().rstrip("/")
    return {
        "account_id": account_id,
        "region": region,
        "token": token,
        "exp": exp,
        "server_url": server_url,
        "jwt": claims,
    }


def parse_majorlogin(data: bytes) -> dict[str, Any]:
    if not data:
        return {}
    candidates: list[bytes] = []
    for variant in VARIANT_ORDER:
        if len(data) % AES.block_size == 0:
            try:
                candidates.append(aes_decrypt(data, variant))
            except Exception:
                pass
        if len(data) > AES.block_size and (len(data) - 1) % AES.block_size == 0:
            try:
                candidates.append(aes_decrypt(data[1:], variant))
            except Exception:
                pass
    candidates.append(data)

    for chunk in candidates:
        if not chunk:
            continue
        for offset in range(0, min(len(chunk) - 1, 160) + 1):
            fields = dec_msg(chunk, offset, lenient=True)
            field8 = fields.get(8)
            if field8 and field8[0] == 2 and field8[1].startswith(b"eyJ"):
                try:
                    token = field8[1].decode()
                except UnicodeDecodeError:
                    continue
                parsed = _parsed_login(fields, token)
                if parsed:
                    return parsed
        match = _JWT_RE.search(chunk)
        if match:
            parsed = _parsed_login({}, match.group(0).decode())
            if parsed:
                return parsed
    return {}


def parse_profile(body: bytes) -> Optional[dict[str, Any]]:
    if not body:
        return None
    try:
        outer = dec_msg(body)
        account = outer.get(1)
        if not account or account[0] != 2:
            return None
        info = dec_msg(account[1])
    except ValueError:
        return None
    uid = info.get(1)
    if not uid or uid[0] != 0 or int(uid[1]) <= 0:
        return None

    def text(field_no: int) -> str:
        entry = info.get(field_no)
        return entry[1].decode(errors="replace") if entry and entry[0] == 2 else ""

    def number(field_no: int) -> int:
        entry = info.get(field_no)
        return int(entry[1]) if entry and entry[0] == 0 else 0

    profile: dict[str, Any] = {
        "uid": int(uid[1]),
        "nickname": text(3),
        "region": text(5),
        "level": number(6),
        # OB55 PersonalShow uses field 21; OB56 reference reads field 15.
        "likes": number(21) if info.get(21, (None, None))[0] == 0 else number(15),
    }
    # Bio/signature is not consistently present in PersonalShow.  Only expose
    # it when a plausible dedicated string field is actually present.
    bio = text(4).strip()
    if bio and bio not in {profile["nickname"], profile["region"]}:
        profile["bio"] = bio
    return profile


# ---------------------------------------------------------------------------
# Garena calls
# ---------------------------------------------------------------------------

def get_session() -> requests.Session:
    return requests.Session()


def fetch_datadome_cookie(session: Any) -> Optional[str]:
    """Best-effort Datadome cookie; failure means proceed without it."""
    data = {
        "cid": "",
        "ddv": "1.13.9",
        "ddvc": "4.0.42",
        "ddk": DATADOME_KEY,
        "request": REGISTER_URL,
        "os": "Android",
        "osr": "13",
        "osn": "TIRAMISU",
        "osv": "33",
        "ua": DATADOME_UA,
        "screen_x": 1280,
        "screen_y": 720,
        "screen_d": 320,
        "events": '[{"id":1, "message":"response validation", "source":"sdk", "date":1788491374294}]',
        "camera": '{"auth":"false", "info":"{}"}',
        "mdl": "CPH2577",
        "prd": "OP574FL1",
        "mnf": "OPPO",
        "dev": "OP574FL1",
        "hrd": "OP574FL1",
        "fgp": "OPPO/CPH2577/OP574FL1:13/AP3A.240617.008/T.R4T2.1d85dd9-1:user/release-keys",
        "tgs": "release-keys",
        "inte": "android-java-okhttp",
    }
    headers = {
        "Host": "api-sdk.datadome.co",
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept-Encoding": "gzip",
        "User-Agent": DATADOME_UA,
    }
    try:
        response = session.post(
            DATADOME_URL, data=data, headers=headers, timeout=REQUEST_TIMEOUT
        )
        if response.status_code != 200:
            return None
        payload = response.json()
        if payload.get("status") != 200:
            return None
        cookie_header = str(payload.get("cookie", "")).strip()
        if not cookie_header:
            return None
        first = cookie_header.split(";", 1)[0].strip()
        if first.startswith("datadome="):
            return first.split("=", 1)[1] or None
        return first or None
    except Exception:
        return None


def _msdk_ua() -> str:
    return (
        f"GarenaMSDK/{MSDK_VERSION}(SM-E135F ;Android 14;en;GB;"
        f"app {VARIANTS['V2']['app_version']} {MSDK_BUILD};)"
    )


def register_guest(session: Any, password: str,
                   cookie: Optional[str]) -> tuple[str, str]:
    payload_obj = {
        "app_id": GOP_CLIENT_ID,
        "client_type": 2,
        "password": password,
        "source": 2,
    }
    body = json.dumps(payload_obj, separators=(",", ":")).encode()
    headers = _with_cookie({
        "User-Agent": _msdk_ua(),
        "Accept": "application/json",
        "Content-Type": "application/json; charset=utf-8",
        "Connection": "Keep-Alive",
        "Accept-Encoding": "gzip",
        "Authorization": f"Signature {sign_gop(body)}",
    }, cookie)
    response = session.post(
        REGISTER_URL, headers=headers, data=body, timeout=REQUEST_TIMEOUT
    )
    check_response(response, "Guest register", secrets=(password,))
    if response.status_code != 200:
        raise ProtocolError(_diagnostic("Guest register", response, secrets=(password,)))
    try:
        payload = response.json()
    except Exception as exc:
        raise ProtocolError(
            "Guest register bad JSON — " + _diagnostic("Guest register", response, secrets=(password,))
        ) from exc
    if payload.get("code") != 0:
        raise ProtocolError(
            f"Guest register failed (code={payload.get('code')}, msg={payload.get('msg')}) — "
            + _diagnostic("Guest register", response, secrets=(password,))
        )
    data = payload.get("data") or {}
    uid = str(data.get("uid", "")).strip()
    if not uid:
        raise ProtocolError(
            "Guest register: uid missing — "
            + _grant_diag("Guest register", response, data)
            + " — body: " + body_preview(response.content, (password,))
        )
    return uid, _grant_diag("Guest register", response, data)


def gop_grant(session: Any, uid: str, password: str,
              cookie: Optional[str] = None) -> dict[str, Any]:
    payload = json.dumps({
        "client_id": GOP_CLIENT_ID,
        "client_secret": GOP_CLIENT_SECRET,
        "client_type": 2,
        "device_id": f"02-dev-{str(uid)[-6:]}",
        "password": password,
        "response_type": "token",
        "uid": int(uid),
    }, separators=(",", ":")).encode()
    headers = _with_cookie({
        "User-Agent": _msdk_ua(),
        "Authorization": f"Signature {sign_gop(payload)}",
        "Accept": "application/json",
        "Content-Type": "application/json; charset=utf-8",
    }, cookie)
    response = session.post(
        GOP_BASE + GOP_GRANT_PATH, headers=headers, data=payload,
        timeout=REQUEST_TIMEOUT,
    )
    check_response(response, "GOP grant", grant="GOP v2", secrets=(password,))
    if response.status_code != 200:
        raise ProtocolError(_diagnostic("GOP grant", response, grant="GOP v2", secrets=(password,)))
    try:
        payload_json = response.json()
    except Exception as exc:
        raise ProtocolError(
            "GOP grant bad JSON — " + _diagnostic("GOP grant", response, grant="GOP v2", secrets=(password,))
        ) from exc
    if payload_json.get("code") != 0:
        raise ProtocolError(
            f"GOP grant failed (code={payload_json.get('code')}, "
            f"msg={payload_json.get('msg')}) — "
            + _diagnostic("GOP grant", response, grant="GOP v2", secrets=(password,))
        )
    data = payload_json.get("data") or {}
    if not data.get("open_id") or not data.get("access_token"):
        raise ProtocolError(
            "GOP grant: open_id/access_token missing — "
            + _grant_diag("GOP grant", response, data)
            + " — body: " + body_preview(response.content, (password,))
        )
    result = dict(data)
    result["_diag"] = _grant_diag("GOP grant", response, data)
    return result


def legacy_grant(session: Any, uid: str, password: str,
                 cookie: Optional[str] = None) -> dict[str, Any]:
    """auto_gen.py get_token_legacy: form grant on connect.garena.com.

    This is the grant the live-proven fresh-guest sequence uses before
    MajorRegister -> ChooseNewbieChoice -> MajorLogin.
    """
    headers = _with_cookie({
        "User-Agent": _msdk_ua(),
        "Accept": "application/json",
        "Accept-Encoding": "gzip",
        "Connection": "Keep-Alive",
    }, cookie)
    response = session.post(
        LEGACY_GRANT_URL,
        headers=headers,
        data={
            "uid": uid,
            "password": password,
            "response_type": "token",
            "client_type": "2",
            "client_secret": GOP_CLIENT_SECRET,
            "client_id": str(GOP_CLIENT_ID),
        },
        timeout=REQUEST_TIMEOUT,
    )
    check_response(response, "legacy grant", grant="legacy", secrets=(password,))
    if response.status_code != 200:
        raise ProtocolError(_diagnostic(
            "legacy grant", response, grant="legacy", secrets=(password,)))
    try:
        data = response.json()
    except Exception as exc:
        raise ProtocolError(
            "legacy grant bad JSON — " + _diagnostic(
                "legacy grant", response, grant="legacy", secrets=(password,))
        ) from exc
    if not data.get("open_id") or not data.get("access_token"):
        raise ProtocolError(
            "legacy grant: open_id/access_token missing — "
            + _grant_diag("legacy grant", response, data)
            + " — body: " + body_preview(response.content, (password,))
        )
    return {
        "open_id": str(data["open_id"]),
        "access_token": str(data["access_token"]),
        "_diag": _grant_diag("legacy grant", response, data),
    }


def form_grant(session: Any, uid: str, password: str,
               cookie: Optional[str] = None) -> dict[str, Any]:
    """Reference OB56 local-flow grant (V3): form POST, exact headers/body."""
    body = (
        f"uid={uid}&password={password}&response_type=token&client_type=2"
        f"&client_secret={GOP_CLIENT_SECRET}&client_id={GOP_CLIENT_ID}"
    )
    headers = _with_cookie({
        "User-Agent": LOGIN_UA,
        "X-Forwarded-For": BD_IP,
        "X-Real-IP": BD_IP,
        "Content-Type": "application/x-www-form-urlencoded",
    }, cookie)
    response = session.post(
        "https://ffmconnect.ppmainecoonghj.com/oauth/guest/token/grant",
        headers=headers, data=body, timeout=REQUEST_TIMEOUT,
    )
    check_response(response, "form grant", variant="V3", grant="form",
                   secrets=(password,))
    if response.status_code != 200:
        raise ProtocolError(_diagnostic(
            "form grant", response, variant="V3", grant="form",
            secrets=(password,)))
    try:
        payload_json = response.json()
    except Exception as exc:
        raise ProtocolError(
            "form grant bad JSON — " + _diagnostic(
                "form grant", response, variant="V3", grant="form",
                secrets=(password,))
        ) from exc
    # Reference reads top-level access_token/open_id; tolerate nested data too.
    data = payload_json.get("data") if isinstance(payload_json.get("data"), dict) else payload_json
    if not data.get("open_id") or not data.get("access_token"):
        raise ProtocolError(
            "form grant: open_id/access_token missing — "
            + _grant_diag("form grant", response, data)
            + " — body: " + body_preview(response.content, (password,))
        )
    return {
        "open_id": str(data["open_id"]),
        "access_token": str(data["access_token"]),
        "_diag": _grant_diag("form grant", response, data),
    }


def _xor_open_id(open_id: str) -> bytes:
    raw = open_id.encode()
    return bytes(byte ^ _XOR_KEY[i % len(_XOR_KEY)] for i, byte in enumerate(raw))


def _auto_gen_nickname() -> str:
    """auto_gen.py generate_nickname: superscript digits + 'MasteR'."""
    number = random.randint(10000, 99999)
    superscript = str.maketrans("0123456789", "⁰¹²³⁴⁵⁶⁷⁸⁹")
    return str(number).translate(superscript) + "MasteR"


def major_register(session: Any, open_id: str, access_token: str,
                   cookie: Optional[str] = None,
                   nickname: Optional[str] = None) -> tuple[Optional[int], str]:
    nick = (nickname or _auto_gen_nickname())[:12]
    fields = {
        1: nick,
        2: access_token,
        3: open_id,
        5: 102000007,
        6: 4,
        7: 1,
        13: 1,
        14: _xor_open_id(open_id),
        15: "en",
        16: 2,
        20: "2.133.8",
        21: 1,
        22: bytes.fromhex(MAJOR_REGISTER_FIELD_22_HEX),
    }
    body = aes_encrypt(enc_msg(fields), "V2")
    headers = _with_cookie({
        "Host": "loginbp.ppmainecoonghj.com",
        "User-Agent": LOGIN_UA,
        "Accept": "*/*",
        "Accept-Encoding": "deflate, gzip",
        "X-GA-SV": "1789636317",
        "Authorization": "Bearer",
        "X-GA": "v1 1",
        "ReleaseVersion": "OB55",
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Unity-Version": "2018.4.12f1",
        "Content-Length": str(len(body)),
    }, cookie)
    response = session.post(
        "https://loginbp.ppmainecoonghj.com/MajorRegister",
        headers=headers, data=body, timeout=REQUEST_TIMEOUT,
    )
    check_response(response, "MajorRegister", secrets=(access_token, open_id))
    if response.status_code != 200:
        raise ProtocolError(_diagnostic(
            "MajorRegister", response, secrets=(access_token, open_id)))
    # Response may have a 64-byte prefix; account id is field 3 when present.
    account_id = None
    for offset in (64, 0):
        if offset < len(response.content):
            fields_out = dec_msg(response.content, offset, lenient=True)
            account = fields_out.get(3)
            if account and account[0] == 0 and int(account[1]) > 0:
                account_id = int(account[1])
                break
    diag = (
        f"MajorRegister HTTP {response.status_code}, "
        f"{len(response.content)} bytes, "
        f"has_account_id={'yes' if account_id else 'no'} — body: "
        + body_preview(response.content, (access_token, open_id))
    )
    return account_id, diag


def major_register_v3(session: Any, open_id: str, access_token: str,
                      cookie: Optional[str] = None) -> tuple[Optional[int], str]:
    """Reference OB56 MajorRegister exactly (fields, XOR key, double pad)."""
    nick = f"r4a_{time.strftime('%M%S')}"[:12]
    xor_key = bytes([207, 207, 207, 205, 207, 206, 200, 207] * 4)
    raw_oid = open_id.encode()
    enc_oid = bytes(raw_oid[i] ^ xor_key[i % 32] for i in range(len(raw_oid)))
    fields = {
        1: nick, 2: access_token, 3: open_id, 5: 102000007, 6: 4, 7: 1,
        13: 1, 14: enc_oid, 15: "bn", 16: 2, 20: "1.135.3", 21: 1,
        22: bytes.fromhex(MAJOR_REGISTER_V3_FIELD_22_HEX),
    }
    # Reference: encrypt_block(pad(body)) and encrypt_block pads again.
    body = aes_encrypt(pad(enc_msg(fields), AES.block_size), "V3")
    headers = _with_cookie({
        "User-Agent": LOGIN_UA,
        "Accept": "*/*",
        "Accept-Encoding": "deflate, gzip",
        "Authorization": "Bearer",
        "X-GA": "v1 1",
        "X-GA-SV": str(int(time.time())),
        "X-Forwarded-For": BD_IP,
        "X-Real-IP": BD_IP,
        "ReleaseVersion": "OB56",
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Unity-Version": "2018.4.12f1",
        "Host": "loginbp.ppmainecoonghj.com",
    }, cookie)
    response = session.post(
        "https://loginbp.ppmainecoonghj.com/MajorRegister",
        headers=headers, data=body, timeout=REQUEST_TIMEOUT,
    )
    check_response(response, "MajorRegister", variant="V3", grant="form",
                   secrets=(access_token, open_id))
    if response.status_code != 200:
        raise ProtocolError(_diagnostic(
            "MajorRegister", response, variant="V3", grant="form",
            secrets=(access_token, open_id)))
    account_id = None
    for offset in (64, 0):
        if offset < len(response.content):
            fields_out = dec_msg(response.content, offset, lenient=True)
            account = fields_out.get(3)
            if account and account[0] == 0 and int(account[1]) > 0:
                account_id = int(account[1])
                break
    diag = (
        f"MajorRegister HTTP {response.status_code}, "
        f"{len(response.content)} bytes, variant V3, grant form, "
        f"has_account_id={'yes' if account_id else 'no'} — body: "
        + body_preview(response.content, (access_token, open_id))
    )
    return account_id, diag


def choose_newbie_choice(session: Any, account_id: int,
                         cookie: Optional[str] = None,
                         choice: int = 3) -> str:
    """auto_gen.py send_newbie_choice: {1: account_id, 2: 1, 3: choice}.

    OB55 AES + headers exactly as the proven generator.  Returns a
    diagnostic line; raises ProtocolError with the body preview on
    non-200 so the step is never invisible in the error chain.
    """
    body = aes_encrypt(enc_msg({1: int(account_id), 2: 1, 3: int(choice)}), "V2")
    headers = _with_cookie({
        "Host": "loginbp.ppmainecoonghj.com",
        "User-Agent": LOGIN_UA,
        "Accept": "*/*",
        "Accept-Encoding": "deflate, gzip",
        "X-GA-SV": "1789636317",
        "Authorization": "Bearer",
        "X-GA": "v1 1",
        "ReleaseVersion": "OB55",
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Unity-Version": "2018.4.12f1",
        "Content-Length": str(len(body)),
    }, cookie)
    response = session.post(
        NEWBIE_URL, headers=headers, data=body, timeout=REQUEST_TIMEOUT,
    )
    check_response(response, "ChooseNewbieChoice")
    if response.status_code != 200:
        raise ProtocolError(_diagnostic("ChooseNewbieChoice", response))
    return (
        f"ChooseNewbieChoice HTTP {response.status_code}, "
        f"{len(response.content)} bytes — body: "
        + body_preview(response.content)
    )


def register_game_account(session: Any, grant: dict[str, Any],
                          cookie: Optional[str], diags: list[str]) -> Optional[int]:
    """MajorRegister (nickname retries) -> ChooseNewbieChoice.

    Appends a diagnostic line for every step to ``diags``.  Anti-bot /
    rate-limit propagate; other failures are recorded and MajorLogin
    still gets its chance to decide.
    """
    account_id = None
    for attempt in range(3):
        if attempt:
            time.sleep(ATTEMPT_DELAY_SECONDS)
        try:
            account_id, diag = major_register(
                session, str(grant["open_id"]), str(grant["access_token"]), cookie
            )
            diags.append(diag)
            if account_id:
                break
        except (AntiBotError, RateLimitError):
            raise
        except Exception as exc:
            diags.append(str(exc))
    if account_id:
        try:
            diags.append(choose_newbie_choice(session, account_id, cookie))
        except (AntiBotError, RateLimitError):
            raise
        except Exception as exc:
            diags.append(str(exc))
    return account_id


def _major_login_once(session: Any, uid: str, open_id: str, access_token: str,
                      region: str, variant: str,
                      cookie: Optional[str],
                      grant: str = "GOP v2") -> dict[str, Any]:
    cluster = cluster_for(region)
    response = session.post(
        cluster["login"] + "/MajorLogin",
        headers=login_headers(variant, cookie),
        data=majorlogin_payload(uid, open_id, access_token, region, variant),
        timeout=REQUEST_TIMEOUT,
    )
    check_response(response, "MajorLogin", variant=variant, grant=grant,
                   secrets=(access_token, open_id))
    lowered_early = (response.content or b"").lower()
    if b"account_not_found" in lowered_early or b"account not found" in lowered_early:
        raise AccountNotFoundError(
            "MajorLogin account_not_found — " + _diagnostic(
                "MajorLogin", response, variant=variant, grant=grant,
                secrets=(access_token, open_id)))
    if response.status_code != 200:
        raise ProtocolError(_diagnostic(
            "MajorLogin", response, variant=variant, grant=grant,
            secrets=(access_token, open_id)))
    lowered = response.content.lower()
    if b"account_not_found" in lowered or b"account not found" in lowered:
        raise AccountNotFoundError(
            "MajorLogin account_not_found — " + _diagnostic(
                "MajorLogin", response, variant=variant, grant=grant,
                secrets=(access_token, open_id)))
    if b"loophole" in lowered:
        raise ProtocolError(
            "MajorLogin loophole rejection — " + _diagnostic(
                "MajorLogin", response, variant=variant, grant=grant,
                secrets=(access_token, open_id)))
    parsed = parse_majorlogin(response.content)
    if not parsed.get("token"):
        raise ProtocolError(
            "MajorLogin unparseable — " + _diagnostic(
                "MajorLogin", response, variant=variant, grant=grant,
                secrets=(access_token, open_id)))
    parsed["variant"] = variant
    parsed["grant"] = grant
    if not parsed.get("region"):
        parsed["region"] = normalise_region(region)
    return parsed


def _major_login_with_503_retry(session: Any, uid: str, open_id: str,
                                access_token: str, region: str, variant: str,
                                cookie: Optional[str],
                                grant: str = "GOP v2") -> dict[str, Any]:
    """One 3s-delayed retry on HTTP 503 (LB hiccup), then give up variant."""
    try:
        return _major_login_once(
            session, uid, open_id, access_token, region, variant, cookie, grant)
    except (AntiBotError, RateLimitError):
        raise
    except ProtocolError as exc:
        if "MajorLogin HTTP 503" not in str(exc):
            raise
        time.sleep(RETRY_503_DELAY_SECONDS)
        return _major_login_once(
            session, uid, open_id, access_token, region, variant, cookie, grant)


def login_with_grant(session: Any, uid: str, grant: dict[str, Any], region: str,
                     cookie: Optional[str] = None,
                     allow_register_retry: bool = True) -> dict[str, Any]:
    """GOP-grant variants only: V1 (OB56 full), then V2 (OB55, last resort)."""
    errors: list[str] = []
    for index, variant in enumerate(("V1", "V2")):
        if index:
            time.sleep(ATTEMPT_DELAY_SECONDS)
        try:
            return _major_login_with_503_retry(
                session, uid, str(grant["open_id"]),
                str(grant["access_token"]), region, variant, cookie, "GOP v2",
            )
        except (AntiBotError, RateLimitError):
            raise
        except ProtocolError as exc:
            errors.append(str(exc))
    raise ProtocolError(" | ".join(errors))


def _login_all_variants(session: Any, uid: str, password: str, region: str,
                        cookie: Optional[str] = None,
                        gop_grant_data: Optional[dict[str, Any]] = None,
                        legacy_grant_data: Optional[dict[str, Any]] = None,
                        prefix_diags: Optional[list[str]] = None,
                        already_registered: bool = False
                        ) -> dict[str, Any]:
    """Variant order V1 -> V3 -> V2 (V2/OB55 503'd three times live).

    Fresh guests arrive here already MajorRegistered + newbie-chosen via
    the auto_gen.py sequence, with the legacy grant preseeded:
    V1(legacy) -> V1(GOP) -> V1(form) -> V3(form) -> V3(GOP) -> V2(GOP).
    Existing accounts: V1(GOP) -> V1(form) -> V3(form) -> V3(GOP) ->
    V2(GOP); on MajorLogin account_not_found specifically, run
    legacy grant -> MajorRegister -> ChooseNewbieChoice once, then
    retry the same variant (the Garena account may exist while the
    game-DB account does not yet).
    """
    errors: list[str] = list(prefix_diags or [])
    grants: dict[str, Optional[dict[str, Any]]] = {
        "GOP v2": gop_grant_data, "form": None, "legacy": legacy_grant_data,
    }
    grant_tried: set[str] = set()
    for kind, data in (("legacy", legacy_grant_data), ("GOP v2", gop_grant_data)):
        if data is not None:
            grant_tried.add(kind)
            # Fresh flow already put grant/register/newbie lines in
            # prefix_diags; only add preseeded grant lines when no prefix.
            if not prefix_diags and data.get("_diag"):
                errors.append(str(data["_diag"]))

    def ensure_grant(kind: str) -> Optional[dict[str, Any]]:
        if kind in grant_tried:
            return grants[kind]
        grant_tried.add(kind)
        try:
            if kind == "GOP v2":
                grants[kind] = gop_grant(session, uid, password, cookie)
            elif kind == "legacy":
                grants[kind] = legacy_grant(session, uid, password, cookie)
            else:
                grants[kind] = form_grant(session, uid, password, cookie)
            if grants[kind] and grants[kind].get("_diag"):
                errors.append(str(grants[kind]["_diag"]))
        except (AntiBotError, RateLimitError):
            raise
        except ProtocolError as exc:
            errors.append(str(exc))
            grants[kind] = None
        return grants[kind]

    registration_done = already_registered

    def ensure_game_registration() -> None:
        nonlocal registration_done
        if registration_done:
            return
        registration_done = True
        grant = ensure_grant("legacy")
        if grant is not None:
            register_game_account(session, grant, cookie, errors)

    if legacy_grant_data is not None:
        plan = (
            ("V1", "legacy"), ("V1", "GOP v2"), ("V1", "form"),
            ("V3", "form"), ("V3", "GOP v2"), ("V2", "GOP v2"),
        )
    else:
        plan = (
            ("V1", "GOP v2"), ("V1", "form"), ("V3", "form"),
            ("V3", "GOP v2"), ("V2", "GOP v2"),
        )

    def attempt(variant: str, kind: str, grant: dict[str, Any]) -> dict[str, Any]:
        return _major_login_with_503_retry(
            session, uid, str(grant["open_id"]),
            str(grant["access_token"]), region, variant, cookie, kind,
        )

    for index, (variant, kind) in enumerate(plan):
        grant = ensure_grant(kind)
        if grant is None:
            continue
        if index:
            time.sleep(ATTEMPT_DELAY_SECONDS)
        try:
            return attempt(variant, kind, grant)
        except (AntiBotError, RateLimitError):
            raise
        except AccountNotFoundError as exc:
            errors.append(str(exc))
            if registration_done:
                continue
            # Game account missing: register + newbie once, retry same variant.
            ensure_game_registration()
            time.sleep(ATTEMPT_DELAY_SECONDS)
            try:
                return attempt(variant, kind, grant)
            except (AntiBotError, RateLimitError):
                raise
            except ProtocolError as retry_exc:
                errors.append(str(retry_exc))
        except ProtocolError as exc:
            errors.append(str(exc))
    raise ProtocolError("JWT login সব variant-এ ব্যর্থ: " + " | ".join(errors))


def login_existing(session: Any, uid: str, password: str, region: str,
                   cookie: Optional[str] = None) -> dict[str, Any]:
    if cookie is None:
        cookie = fetch_datadome_cookie(session)
    return _login_all_variants(session, uid, password, region, cookie)


def create_guest_account(session: Any, region: str) -> dict[str, Any]:
    """auto_gen.py fresh sequence, live-proven 2026-12-08:

    Datadome -> guest register -> legacy grant -> MajorRegister ->
    ChooseNewbieChoice -> MajorLogin variants.  Note auto_gen.py does
    not pass the requested region into register/grant/MajorRegister/
    newbie (region only enters GetLoginData and, in our V1/V2
    fingerprint, MajorLogin field 26); the account's real region is
    whatever Garena assigns and is reported from the JWT.
    """
    region = normalise_region(region)
    cookie = fetch_datadome_cookie(session)
    password = "FF" + secrets.token_hex(10).upper()
    uid, register_diag = register_guest(session, password, cookie)
    diags: list[str] = [register_diag]

    grant = legacy_grant(session, uid, password, cookie)
    if grant.get("_diag"):
        diags.append(str(grant["_diag"]))

    account_id = register_game_account(session, grant, cookie, diags)

    try:
        login = _login_all_variants(
            session, uid, password, region, cookie,
            legacy_grant_data=grant,
            prefix_diags=diags,
            already_registered=account_id is not None,
        )
    except (AntiBotError, RateLimitError) as exc:
        raise type(exc)(f"{' | '.join(diags)} | {exc}") from exc
    return {
        "uid": uid,
        "password": password,
        "region": login.get("region") or region,
        "account_id": login.get("account_id") or account_id,
        "jwt_token": login["token"],
        "exp": login["exp"],
        "variant": login["variant"],
        "grant": login.get("grant"),
    }


def query_profile(session: Any, token: str, target_uid: str, region: str,
                  variant: str = "V2") -> dict[str, Any]:
    cluster = cluster_for(region)
    gateway_host = cluster["gateway"].split("://", 1)[1]
    response = session.post(
        cluster["gateway"] + "/GetPlayerPersonalShow",
        headers=profile_headers(token, variant, gateway_host),
        data=profile_payload(target_uid, variant),
        timeout=REQUEST_TIMEOUT,
    )
    check_response(response, "GetPlayerPersonalShow", variant=variant,
                   secrets=(token,))
    if response.status_code != 200:
        raise ProtocolError(_diagnostic(
            "Profile", response, variant=variant, secrets=(token,)))
    profile = parse_profile(response.content)
    if not profile:
        raise ProtocolError(
            "Profile unparseable — " + _diagnostic(
                "Profile", response, variant=variant, secrets=(token,)))
    return profile


def send_like(session: Any, token: str, target_uid: str, region: str,
              variant: str = "V2") -> dict[str, Any]:
    cluster = cluster_for(region)
    response = session.post(
        cluster["gateway"] + "/LikeProfile",
        headers=like_headers(token, variant),
        data=like_payload(target_uid, region, variant),
        timeout=REQUEST_TIMEOUT,
    )
    check_response(response, "LikeProfile", variant=variant, secrets=(token,))
    body = response.content or b""
    text = body.decode(errors="replace")[:120] if body else ""
    if response.status_code == 200 and len(body) == 0:
        note = "empty HTTP 200 — count হয়নি বলে ধরা হচ্ছে; after count-ই প্রমাণ"
    elif response.status_code == 200 and "invalid" in text.lower():
        note = "signature invalid — like count হয়নি"
    elif response.status_code == 200:
        note = "HTTP 200 with body — after count দিয়ে যাচাই করা হয়েছে"
    else:
        note = f"HTTP {response.status_code} — like count হয়নি"
    return {"http": response.status_code, "len": len(body), "note": note}


# ---------------------------------------------------------------------------
# /info token cache (per warm Vercel instance only)
# ---------------------------------------------------------------------------

_info_cache: dict[str, dict[str, Any]] = {}
_info_cache_lock = threading.Lock()


def get_info_token(session: Any, region: str) -> dict[str, Any]:
    region = normalise_region(region)
    now = time.time()
    with _info_cache_lock:
        cached = _info_cache.get(region)
        if cached and cached["cached_until"] > now and cached["exp"] > now + 600:
            return dict(cached)
    guest = create_guest_account(session, region)
    entry = {
        "token": guest["jwt_token"],
        "exp": guest["exp"],
        "region": guest["region"],
        "variant": guest["variant"],
        "cached_until": now + INFO_CACHE_SECONDS,
    }
    with _info_cache_lock:
        _info_cache[region] = entry
    return dict(entry)


def clear_info_token(region: str) -> None:
    with _info_cache_lock:
        _info_cache.pop(normalise_region(region), None)


# ---------------------------------------------------------------------------
# HTTP API
# ---------------------------------------------------------------------------

def _json_error(message: str, status: int = 400):
    return jsonify({"status": "error", "error": message}), status


def _valid_uid(value: Any) -> Optional[str]:
    uid = str(value or "").strip()
    return uid if uid.isdigit() and 5 <= len(uid) <= 15 else None


def _count(value: Any, default: int = 1) -> int:
    try:
        count = int(value)
    except (TypeError, ValueError):
        count = default
    return max(1, min(10, count))


def _api_key_ok() -> bool:
    expected = os.environ.get("API_KEY", "").strip()
    if not expected:
        return True
    supplied = request.headers.get("X-API-Key") or request.args.get("key") or ""
    return hmac.compare_digest(str(supplied), expected)


def _require_api_key():
    if _api_key_ok():
        return None
    return _json_error("API key লাগবে — X-API-Key header অথবা ?key= দিন।", 401)


@app.get("/")
def root():
    return jsonify({
        "status": "online",
        "service": "Free Fire Guest / Info / Like API",
        "endpoints": {
            "info": "/info?uid=<uid>&region=BD",
            "gen": "/gen?count=1&region=BD",
            "like": "/like?target_uid=<uid>&count=1&region=BD",
            "jwt": "/jwt?uid=<uid>&pass=<password>&region=BD (POST JSON preferred)",
        },
        "api_key_required_for_gen_like_jwt": bool(os.environ.get("API_KEY")),
        "note": (
            "Vercel IP-তেও Garena anti-bot/rate-limit দিতে পারে — guarantee নেই। "
            "Like count বাড়া before/after দিয়ে যাচাই করা হয়।"
        ),
    })


@app.get("/info")
def info():
    uid = _valid_uid(request.args.get("uid"))
    if not uid:
        return _json_error("Valid numerical Free Fire UID লাগবে (?uid=5159752466)।")
    region = normalise_region(request.args.get("region", "BD"))
    session = get_session()
    try:
        token_entry = get_info_token(session, region)
        try:
            profile = query_profile(
                session, token_entry["token"], uid, region, token_entry["variant"]
            )
        except (AntiBotError, RateLimitError):
            raise
        except ProtocolError:
            # Cached token may have been revoked; mint one fresh guest once.
            clear_info_token(region)
            token_entry = get_info_token(session, region)
            profile = query_profile(
                session, token_entry["token"], uid, region, token_entry["variant"]
            )
        return jsonify({"status": "success", "profile": profile})
    except ProtocolError as exc:
        return _json_error(str(exc), exc.status_code)
    except requests.RequestException as exc:
        return _json_error(f"Network error: {exc}", 502)


@app.get("/gen")
def gen():
    denied = _require_api_key()
    if denied:
        return denied
    count = _count(request.args.get("count", 1))
    region = normalise_region(request.args.get("region", "BD"))
    session = get_session()
    accounts: list[dict[str, Any]] = []
    errors: list[str] = []
    for index in range(count):
        if index:
            time.sleep(ATTEMPT_DELAY_SECONDS)
        try:
            guest = create_guest_account(session, region)
            accounts.append({
                "uid": guest["uid"],
                "password": guest["password"],
                "region": guest["region"],
            })
        except (AntiBotError, RateLimitError) as exc:
            errors.append(str(exc))
            break
        except (ProtocolError, requests.RequestException) as exc:
            errors.append(str(exc))
    if not accounts:
        status = 503 if errors and "anti-bot" in errors[0] else 502
        return jsonify({
            "status": "error",
            "error": errors[0] if errors else "Account তৈরি হয়নি।",
            "accounts": [],
            "errors": errors,
        }), status
    return jsonify({
        "status": "success",
        "requested": count,
        "created": len(accounts),
        "accounts": accounts,
        "errors": errors,
        "warning": (
            "এই password শুধু নিজের কাছে রাখুন। Public API দিয়ে বানালে "
            "account private থাকে না; main account এখানে ব্যবহার করবেন না।"
        ),
    })


@app.get("/like")
def like():
    denied = _require_api_key()
    if denied:
        return denied
    target_uid = _valid_uid(
        request.args.get("target_uid") or request.args.get("uid")
    )
    if not target_uid:
        return _json_error("Valid target_uid লাগবে (?target_uid=5159752466)।")
    count = _count(request.args.get("count", 1))
    region = normalise_region(request.args.get("region", "BD"))
    session = get_session()
    attempts: list[dict[str, Any]] = []
    errors: list[str] = []
    before: Optional[int] = None
    after: Optional[int] = None
    profile_token: Optional[dict[str, Any]] = None

    try:
        for index in range(count):
            if index:
                time.sleep(ATTEMPT_DELAY_SECONDS)
            guest = create_guest_account(session, region)
            if profile_token is None:
                profile_token = guest
                try:
                    before_profile = query_profile(
                        session, guest["jwt_token"], target_uid, region,
                        guest["variant"],
                    )
                    before = int(before_profile["likes"])
                except (AntiBotError, RateLimitError):
                    raise
                except ProtocolError as exc:
                    errors.append(f"before profile: {exc}")
            attempt = send_like(
                session, guest["jwt_token"], target_uid, region, guest["variant"]
            )
            attempt["sender_uid"] = guest["uid"]
            attempts.append(attempt)

        if profile_token is not None:
            for poll in range(LIKE_POLL_ATTEMPTS):
                time.sleep(LIKE_POLL_DELAY_SECONDS)
                try:
                    after_profile = query_profile(
                        session, profile_token["jwt_token"], target_uid, region,
                        profile_token["variant"],
                    )
                    after = int(after_profile["likes"])
                except (AntiBotError, RateLimitError):
                    raise
                except ProtocolError as exc:
                    errors.append(f"after profile poll {poll + 1}: {exc}")
                if before is not None and after is not None and after > before:
                    break
    except (AntiBotError, RateLimitError) as exc:
        return jsonify({
            "status": "error",
            "error": str(exc),
            "target_uid": target_uid,
            "before": before,
            "after": after,
            "added": (after - before) if before is not None and after is not None else None,
            "attempts": attempts,
            "errors": errors,
        }), exc.status_code
    except (ProtocolError, requests.RequestException) as exc:
        errors.append(str(exc))

    added = (after - before) if before is not None and after is not None else None
    return jsonify({
        "status": "success" if attempts else "error",
        "target_uid": target_uid,
        "region": region,
        "requested": count,
        "before": before,
        "after": after,
        "added": added,
        "attempts": attempts,
        "errors": errors,
        "note": (
            "added-ই আসল ফল। Empty HTTP 200 মানে like count হয়েছে বলে ধরা হয়নি।"
        ),
    }), (200 if attempts else 502)


@app.route("/jwt", methods=["GET", "POST"])
def jwt():
    denied = _require_api_key()
    if denied:
        return denied
    payload = request.get_json(silent=True) or {} if request.method == "POST" else {}
    uid = _valid_uid(payload.get("uid") or request.args.get("uid"))
    password = str(
        payload.get("pass") or payload.get("password")
        or request.args.get("pass") or request.args.get("password") or ""
    )
    region = normalise_region(payload.get("region") or request.args.get("region", "BD"))
    if not uid or not password:
        return _json_error("uid এবং pass লাগবে। POST JSON ব্যবহার করা নিরাপদ।")
    session = get_session()
    try:
        login = login_existing(session, uid, password, region)
        return jsonify({
            "status": "success",
            "uid": uid,
            "jwt_token": login["token"],
            "exp": login["exp"],
            "region": login["region"] or region,
            "variant": login["variant"],
            "warning": (
                "শুধু নিজের account ব্যবহার করুন। GET URL-এ password log/history-তে "
                "থাকতে পারে — POST JSON body ব্যবহার করুন। Main account দেবেন না।"
            ),
        })
    except ProtocolError as exc:
        return _json_error(str(exc), exc.status_code)
    except requests.RequestException as exc:
        return _json_error(f"Network error: {exc}", 502)


@app.errorhandler(404)
def not_found(_error):
    return _json_error("Endpoint পাওয়া যায়নি। / খুলে endpoint list দেখুন।", 404)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")), debug=False)
