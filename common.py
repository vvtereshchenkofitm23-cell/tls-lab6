"""Спільні функції протоколу ЛР6 (сервер і клієнт).

Повідомлення – один JSON-об'єкт на рядок усередині TLS-каналу.
Поле "hmac" = HMAC-SHA256(ключ сесії, канонічний JSON усіх інших полів),
де канонічний JSON – відсортовані ключі, без пробілів, UTF-8.
"""
import base64, hashlib, hmac, json

ALPN = "lab6/1"
MAX_LINE = 4 * 1024 * 1024          # максимальна довжина рядка протоколу (base64)
MAX_PAYLOAD = 2 * 1024 * 1024       # максимальний розмір даних в одному повідомленні
TLS12_CIPHERS = "ECDHE+AESGCM:ECDHE+CHACHA20:!aNULL:!eNULL:!MD5:!DSS:!SHA1"


def canonical(obj: dict) -> bytes:
    return json.dumps({k: v for k, v in obj.items() if k != "hmac"}, sort_keys=True,
                      separators=(",", ":"), ensure_ascii=False).encode()


def sign(key: bytes, obj: dict) -> dict:
    obj = dict(obj)
    obj["hmac"] = hmac.new(key, canonical(obj), hashlib.sha256).hexdigest()
    return obj


def verify(key: bytes, obj: dict) -> bool:
    tag = obj.get("hmac")
    if not isinstance(tag, str):
        return False
    return hmac.compare_digest(hmac.new(key, canonical(obj), hashlib.sha256).hexdigest(), tag)


def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode()


def b64d(s: str) -> bytes:
    return base64.b64decode(s.encode(), validate=True)


def dumps(obj: dict) -> bytes:
    return (json.dumps(obj, ensure_ascii=False) + "\n").encode()
