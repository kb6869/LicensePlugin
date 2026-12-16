#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
本地卡密生成器 - 与 LicensePlugin.m 的 HMAC 逻辑完全一致
用法:
  python keygen_local.py <机器码> [数量]
  python keygen_local.py ABC-1234-XXXX 5
"""
import hmac
import hashlib
import secrets
import sys

# 必须与 LicensePlugin.m 里的 SECRET_KEY 一致
SECRET_KEY = "XHEYE_WATERMARK_2026_SECRET_KEY"
CARD_PREFIX = "XC"

def hmac_sha256(key: str, data: str) -> str:
    """与插件里的 hmac_sha256 一致"""
    return hmac.new(key.encode(), data.encode(), hashlib.sha256).hexdigest()

def generate_card(machine_code: str) -> str:
    """生成一张卡密 (绑定机器码)"""
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    random_part = ''.join(secrets.choice(alphabet) for _ in range(10))

    # 与插件 verifyCard 完全一致的逻辑
    hmac_input = f"{CARD_PREFIX}{random_part}"
    hmac_key = f"{SECRET_KEY}|{machine_code}"
    check = hmac_sha256(hmac_key, hmac_input).upper()[:4]

    card = f"{CARD_PREFIX}{random_part}{check}"
    return f"{card[0:4]}-{card[4:8]}-{card[8:12]}-{card[12:16]}"

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("用法: python keygen_local.py <机器码> [数量]")
        print("示例: python keygen_local.py ABC-1234-XXXX 5")
        sys.exit(1)

    machine_code = sys.argv[1]
    count = int(sys.argv[2]) if len(sys.argv) > 2 else 1

    print(f"机器码: {machine_code}")
    print(f"生成 {count} 张卡密:\n")

    for i in range(count):
        card = generate_card(machine_code)
        print(f"  {card}")

    print(f"\n把卡密发给用户, 用户在弹窗里输入即可激活")
