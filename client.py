#!/usr/bin/env python3
"""ЛР6. TLS-клієнт: перевірка сертифіката сервера, автентифікація, передача даних з HMAC.

    python client.py --user alice --msg "hello TLS"                 # пароль запитується (getpass)
    python client.py --user alice --file data/test.txt
    python client.py --user bob --op admin_stats
    python client.py --user alice --cert certs/client.crt --key certs/client.key   # mTLS

Негативні сценарії: --tamper, --replay, --bad-token, --wait N, --attempts N,
--server-name wrong.example, --no-ca, --tls-max 1.1, --plain.
"""
import argparse, getpass, hashlib, json, os, socket, ssl, sys, time, warnings

warnings.filterwarnings("ignore", category=DeprecationWarning)

from common import ALPN, b64e, dumps, sign, verify

G, R, Y, B, C, D, X = "\x1b[32m", "\x1b[31m", "\x1b[33m", "\x1b[1m", "\x1b[36m", "\x1b[2m", "\x1b[0m"


def step(n, text):
    print(f"{B}[{n}]{X} {text}")


def kv(k, v, color=""):
    print(f"    {k:<22}{color}{v}{X if color else ''}")


class ProtocolError(Exception):
    pass


class LabClient:
    def __init__(self, host, port, server_name="localhost", ca=None, cert=None, key=None,
                 tls_max=None, system_ca=False, timeout=10):
        self.host, self.port, self.server_name = host, port, server_name
        self.ca, self.cert, self.key, self.tls_max, self.system_ca = ca, cert, key, tls_max, system_ca
        self.timeout = timeout
        self.sock = self.rf = None
        self.token = self.session_key = None
        self.seq = 0

    # ---------------------------------------------------- TLS
    def context(self):
        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=None if self.system_ca else self.ca)
        # create_default_context: CERT_REQUIRED + check_hostname=True – перевірку НЕ вимкнено
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        if self.tls_max == "1.1":                       # лише для демонстрації відмови сервера
            ctx.minimum_version = ssl.TLSVersion.TLSv1
            ctx.maximum_version = ssl.TLSVersion.TLSv1_1
            ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        elif self.tls_max == "1.2":
            ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_alpn_protocols([ALPN])
        if self.cert:
            ctx.load_cert_chain(self.cert, self.key)
        return ctx

    def connect(self):
        raw = socket.create_connection((self.host, self.port), timeout=self.timeout)
        t0 = time.perf_counter()
        try:
            self.sock = self.context().wrap_socket(raw, server_hostname=self.server_name)
        except Exception:
            raw.close()
            raise
        self.handshake_ms = (time.perf_counter() - t0) * 1000
        # TLS 1.3: сервер перевіряє клієнтський сертифікат ПІСЛЯ Finished клієнта, тож можлива
        # відмова (alert) приходить окремо – коротко чекаємо на неї, щоб не надсилати облікові дані
        self.sock.settimeout(0.25)
        try:
            if self.sock.recv(1) == b"":
                raise ConnectionResetError("сервер закрив з'єднання після рукостискання")
        except (socket.timeout, ssl.SSLWantReadError):
            pass
        except Exception:
            self.sock.close()
            raise
        self.sock.settimeout(self.timeout)
        self.rf = self.sock.makefile("rb")
        return self.sock

    def tls_info(self):
        s = self.sock
        name, proto, bits = s.cipher()
        cert = s.getpeercert()
        der = s.getpeercert(binary_form=True)
        info = {"version": s.version(), "cipher": name, "bits": bits, "alpn": s.selected_alpn_protocol(),
                "handshake_ms": round(self.handshake_ms, 1),
                "subject": ", ".join(f"{k}={v}" for x in cert["subject"] for k, v in x),
                "issuer": ", ".join(f"{k}={v}" for x in cert["issuer"] for k, v in x),
                "san": ", ".join(f"{'IP' if t.startswith('IP') else t}:{v}" for t, v in cert.get("subjectAltName", ())),
                "valid": f"{cert['notBefore']} – {cert['notAfter']}",
                "serial": cert.get("serialNumber"),
                "sha256": hashlib.sha256(der).hexdigest().upper(),
                "chain": [], "pubkey": "?", "sigalg": "?"}
        try:
            from cryptography import x509
            c = x509.load_der_x509_certificate(der)
            pk = c.public_key()
            info["pubkey"] = f"{type(pk).__name__.replace('_', '').replace('PublicKey', '')} " \
                             f"{getattr(getattr(pk, 'curve', None), 'name', '')} {pk.key_size} біт".replace("  ", " ")
            info["sigalg"] = c.signature_algorithm_oid._name
        except Exception:
            pass
        try:
            from cryptography import x509
            from cryptography.x509.oid import NameOID
            for d in s.get_verified_chain():          # Python 3.13+: DER-ланцюжок, перевірений OpenSSL
                cc = x509.load_der_x509_certificate(d if isinstance(d, bytes) else d.public_bytes(ssl.ENCODING_DER))
                info["chain"].append(cc.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value)
        except Exception:
            pass
        return info

    # ---------------------------------------------------- протокол
    def send_raw(self, obj):
        self.sock.sendall(dumps(obj))

    def recv(self):
        line = self.rf.readline()
        if not line:
            raise ProtocolError("сервер закрив з'єднання")
        return json.loads(line)

    def auth(self, user, password):
        self.send_raw({"op": "auth", "username": user, "password": password})
        r = self.recv()
        if r.get("code") == 200:
            self.token, self.session_key = r["token"], bytes.fromhex(r["session_key"])
            self.seq = 0
        return r

    def request(self, op, *, tamper=False, token=None, seq=None, **fields):
        self.seq += 1
        msg = {"op": op, "token": token or self.token, "seq": self.seq if seq is None else seq, **fields}
        msg = sign(self.session_key or b"\0" * 32, msg)
        if tamper and "payload" in msg:                 # підміна даних ПІСЛЯ обчислення HMAC
            msg["payload"] = b64e(b"tampered" + os.urandom(4))
        self.last = msg
        self.send_raw(msg)
        r = self.recv()
        valid = bool(self.session_key) and verify(self.session_key, r)
        r["_signed"], r["_valid"] = "hmac" in r, valid
        return r

    def close(self):
        try:
            if self.sock:
                self.send_raw({"op": "quit"})
                self.recv()
        except Exception:
            pass
        try:
            self.sock.close()
        except Exception:
            pass


def show_resp(r):
    code = r.get("code")
    col = G if code == 200 else (Y if code in (401, 403, 409, 429) else R)
    body = {k: v for k, v in r.items() if not k.startswith("_") and k not in ("hmac", "session_key", "token")}
    print(f"    відповідь: {col}{code}{X} {json.dumps(body, ensure_ascii=False)}")
    if r.get("_signed"):
        print(f"    HMAC відповіді: {G + 'вірний' if r['_valid'] else R + 'НЕВІРНИЙ'}{X}")
    else:
        print(f"    {D}відповідь без HMAC (сесію не встановлено або токен не розпізнано){X}")


def main():
    ap = argparse.ArgumentParser(description="TLS-клієнт ЛР6")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8443)
    ap.add_argument("--server-name", default="localhost", help="ім'я для SNI та перевірки SAN")
    ap.add_argument("--ca", default="certs/ca.crt")
    ap.add_argument("--no-ca", action="store_true", help="довіряти лише системним CA (демонстрація відмови)")
    ap.add_argument("--cert"); ap.add_argument("--key")
    ap.add_argument("--user", default="alice")
    ap.add_argument("--password", help="(небезпечно: видно в історії) – краще ввести через запит")
    ap.add_argument("--msg", default="hello TLS")
    ap.add_argument("--file")
    ap.add_argument("--op", default="data", choices=["data", "whoami", "admin_stats", "none"])
    ap.add_argument("--tamper", action="store_true", help="змінити дані після обчислення HMAC")
    ap.add_argument("--replay", action="store_true", help="повторно надіслати те саме повідомлення")
    ap.add_argument("--bad-token", action="store_true")
    ap.add_argument("--wait", type=float, default=0, help="пауза після входу (перевірка TTL токена)")
    ap.add_argument("--attempts", type=int, default=1, help="кількість спроб входу (демонстрація блокування)")
    ap.add_argument("--tls-max", choices=["1.1", "1.2", "1.3"])
    ap.add_argument("--plain", action="store_true", help="підключитися БЕЗ TLS (демонстрація)")
    ap.add_argument("--brief", action="store_true", help="не виводити деталі сертифіката")
    a = ap.parse_args()

    if a.plain:
        step(1, f"TCP {a.host}:{a.port} БЕЗ TLS – надсилаю auth відкритим текстом")
        s = socket.create_connection((a.host, a.port), timeout=5)
        s.sendall(dumps({"op": "auth", "username": a.user, "password": a.password or "Plain-Text-123"}))
        try:
            data = s.recv(4096)
            print(f"    отримано {len(data)} Б: {data[:60]!r}")
            print(f"    {R}сервер не прийняв відкритий текст – з'єднання закрито{X}")
        except (ConnectionResetError, OSError) as e:
            print(f"    {R}{type(e).__name__}: {e}{X} – сервер не прийняв з'єднання без TLS")
        return 2

    password = a.password          # пароль запитується лише після успішної перевірки сертифіката сервера
    rc = 0
    for attempt in range(1, a.attempts + 1):
        cl = LabClient(a.host, a.port, a.server_name, a.ca, a.cert, a.key, a.tls_max, a.no_ca)
        if a.attempts == 1 or attempt == 1:
            step(1, f"TCP-з'єднання з {a.host}:{a.port}, TLS-рукостискання (SNI={a.server_name})")
        try:
            cl.connect()
        except ssl.SSLCertVerificationError as e:
            print(f"    {R}TLS FAIL: перевірка сертифіката не пройдена – {e.verify_message} "
                  f"(код {e.verify_code}){X}\n    з'єднання розірвано, облікові дані НЕ надсилалися")
            return 3
        except ssl.SSLError as e:
            print(f"    {R}TLS FAIL: {e.reason or e}{X}\n    з'єднання розірвано, облікові дані НЕ надсилалися")
            return 3
        except (ConnectionError, OSError) as e:
            print(f"    {R}{type(e).__name__}: {e}{X}")
            return 3
        if attempt == 1:
            i = cl.tls_info()
            kv("протокол", i["version"], G)
            kv("cipher suite", f"{i['cipher']} ({i['bits']} біт, AEAD)" if "GCM" in i["cipher"] or
               "CHACHA" in i["cipher"] else f"{i['cipher']} ({i['bits']} біт)", G)
            kv("ALPN", i["alpn"])
            kv("рукостискання", f"{i['handshake_ms']} мс")
            if not a.brief:
                kv("сертифікат (Subject)", i["subject"])
                kv("видавець (Issuer)", i["issuer"])
                kv("SAN", i["san"])
                kv("строк дії", i["valid"])
                kv("серійний номер", i["serial"])
                kv("ключ / підпис", f"{i['pubkey']} / {i['sigalg']}")
                kv("SHA-256 відбиток", i["sha256"][:32] + "…")
                if i["chain"]:
                    kv("ланцюжок довіри", " → ".join(i["chain"]))
                if a.cert:
                    kv("клієнтський серт.", f"{a.cert} (mTLS)")
            kv("перевірка", "ланцюжок валідний, ім'я хоста збігається з SAN", G)
        if password is None:
            password = getpass.getpass(f"    Пароль для {a.user}: ")
        if a.attempts > 1:
            r = cl.auth(a.user, password)
            col = G if r["code"] == 200 else (Y if r["code"] == 401 else R)
            extra = f", retry_after={r['retry_after']} с" if "retry_after" in r else ""
            print(f"    спроба {attempt}: {col}{r['code']} {r.get('err', 'OK')}{X}{extra}")
            cl.close()
            continue

        step(2, f"Автентифікація користувача {a.user} (логін/пароль усередині TLS)")
        r = cl.auth(a.user, password)
        if r.get("code") != 200:
            col = Y if r.get("code") in (401, 429) else R
            print(f"    {col}AUTH FAIL: {r.get('code')} {r.get('err')}{X}"
                  + (f", повторити через {r['retry_after']} с" if "retry_after" in r else ""))
            cl.close()
            return 4
        print(f"    {G}AUTH OK 200{X}: роль={r['role']}, токен {r['token'][:8]}… (TTL {r['ttl']} с), "
              f"ключ сесії HMAC {len(cl.session_key) * 8} біт")
        if a.wait:
            print(f"    {D}очікування {a.wait:g} с …{X}", flush=True)
            time.sleep(a.wait)

        if a.op == "data":
            if a.file:
                data = open(a.file, "rb").read()
                fields = {"payload": b64e(data), "name": os.path.basename(a.file)}
                what = f"файл {a.file} ({len(data)} Б)"
            else:
                data = a.msg.encode()
                fields = {"payload": b64e(data)}
                what = f"повідомлення «{a.msg}» ({len(data)} Б)"
            local = hashlib.sha256(data).hexdigest()
            step(3, f"Надсилання: {what} + HMAC-SHA256" + (f" {R}[дані змінено після HMAC]{X}" if a.tamper else "")
                 + (f" {R}[чужий токен]{X}" if a.bad_token else ""))
            r = cl.request("data", tamper=a.tamper, token="forged-" + os.urandom(8).hex() if a.bad_token else None,
                           **fields)
            show_resp(r)
            if r.get("code") == 200:
                ok = r.get("sha256") == local
                print(f"    SHA-256 локально {local[:16]}…, сервер {r['sha256'][:16]}… → "
                      f"{G + 'збігається' if ok else R + 'НЕ збігається'}{X}")
            if a.replay:
                step("3b", f"Повторна відправка того самого повідомлення (seq={cl.last['seq']}) – атака повтору")
                cl.send_raw(cl.last)
                r2 = cl.recv()
                valid = verify(cl.session_key, r2)
                r2["_signed"], r2["_valid"] = "hmac" in r2, valid
                show_resp(r2)
                r = r2
        elif a.op in ("whoami", "admin_stats"):
            step(3, f"Запит {a.op}")
            r = cl.request(a.op, token="forged-" + os.urandom(8).hex() if a.bad_token else None)
            show_resp(r)
        rc = 0 if r.get("code") == 200 else 5
        step(4, "Завершення сесії (logout, quit)")
        try:
            cl.request("logout")
        except Exception:
            pass
        cl.close()
    return rc


if __name__ == "__main__":
    sys.exit(main())
