# -*- coding: utf-8 -*-
"""JWT 离线增强检查：HS256 弱密钥字典校验 + exp 有效性判定。

纯标准库，不发包、不回显命中的密钥本体（证据只写"内置字典第 N 条"），
避免把可复现的凭据直接写进对外报告。
"""
import base64
import hashlib
import hmac
import json
import os
import time

# 常见默认/弱签名密钥（离线字典，按命中顺序编号；顺序不代表风险高低）
WEAK_SECRETS = (
    "secret", "secret123", "secretkey", "mysecret", "jwtsecret", "jwt_secret",
    "jwt.secret", "jwt-secret", "JWT_SECRET", "SECRET_KEY", "appsecret",
    "123456", "12345678", "123456789", "1234567890", "111111", "000000",
    "admin", "admin123", "admin@123", "password", "password123", "qwerty",
    "abc123", "test", "test123", "dev", "demo", "changeme", "default",
    "yudao", "ruoyi", "yudao-secret", "ruoyi-secret", "yudao123", "ruoyi123",
    "spring", "springboot", "spring-boot", "oauth2", "access_token",
    "token", "token123", "apikey", "api_key", "privatekey", "private_key",
    "123123", "654321", "888888", "666666", "112233", "1q2w3e4r", "1qaz2wsx",
    "qwe123", "asd123", "zxc123", "a123456", "aa123456", "abc123456",
    "P@ssw0rd", "Passw0rd", "Admin@123", "admin888", "root", "root123",
    "letmein", "welcome", "welcome1", "iloveyou", "monkey", "dragon",
    "sunshine", "princess", "football", "baseball", "master", "shadow",
    "superman", "trustno1", "starwars", "batman", "passw0rd", "p@ssword",
    "hello", "hello123", "world", "world123", "guest", "guest123", "user",
    "user123", "system", "system123", "server", "server123", "local",
    "localhost", "prod", "product", "production", "staging", "beta",
    "key", "key123", "sign", "signkey", "signingkey", "hmac", "sha256",
    "jwt", "jwt@123", "token_secret", "auth_secret", "authsecret",
    "access-secret", "refresh-secret", "my-super-secret", "supersecret",
    "s3cr3t", "s3cret", "hunter2", "correcthorsebatterystaple",
    "0123456789abcdef", "0123456789abcdef0123456789abcdef",
    "00000000000000000000000000000000", "ffffffffffffffffffffffffffffffff",
)

MAX_EXTRA_SECRETS = 5000
MAX_EXP_DAYS = 30


def _b64d(s):
    try:
        s += "=" * (-len(s) % 4)
        return base64.urlsafe_b64decode(s)
    except Exception:
        return b""


def _signature_ok(tok, key):
    parts = tok.split(".")
    if len(parts) != 3:
        return False
    signing = (parts[0] + "." + parts[1]).encode("ascii", "replace")
    want = _b64d(parts[2])
    if not want:
        return False
    got = hmac.new(key.encode("utf-8"), signing, hashlib.sha256).digest()
    return hmac.compare_digest(got, want)


def check_hs256_weak(tok, wordlist_path=""):
    """返回 {"tested": N, "hit_index": i, "source": "builtin"|"wordlist"}；未命中则无 hit_*。"""
    keys = [(k, "builtin") for k in WEAK_SECRETS]
    if wordlist_path:
        try:
            p = os.path.abspath(wordlist_path)
            if os.path.isfile(p):
                with open(p, encoding="utf-8", errors="replace") as f:
                    for line in f:
                        k = line.strip()
                        if k and not k.startswith("#"):
                            keys.append((k, "wordlist"))
                            if len(keys) >= MAX_EXTRA_SECRETS:
                                break
        except Exception:
            pass
    for i, (k, src) in enumerate(keys, 1):
        if _signature_ok(tok, k):
            return {"tested": i, "hit_index": i, "source": src}
    return {"tested": len(keys)}


def check_expiry(payload, now=None):
    """检查 exp 声明；返回 None 表示未发现明显问题。"""
    now = int(now if now is not None else time.time())
    if "exp" not in payload:
        return {"issue": "missing", "detail": "JWT 载荷无 exp 声明，令牌可能永不过期"}
    try:
        exp = int(payload["exp"])
    except (TypeError, ValueError):
        return {"issue": "invalid", "detail": "JWT exp 声明不是合法数字"}
    if exp < now:
        return {"issue": "expired_but_accepted", "detail": "令牌已过期但服务端仍接受其登录态"}
    days = (exp - now) / 86400.0
    if days > MAX_EXP_DAYS:
        return {"issue": "too_long", "days": round(days, 1),
                "detail": "令牌有效期约 %.1f 天，超过 %d 天建议上限" % (days, MAX_EXP_DAYS)}
    return None
