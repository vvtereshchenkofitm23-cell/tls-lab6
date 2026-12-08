#!/usr/bin/env python3
"""ЛР6. TLS-сервер з автентифікацією, контролем доступу, перевіркою цілісності та журналюванням.

    python server.py --cert certs/server.crt --key certs/server.key --ca certs/ca.crt
    python server.py ... --require-client-cert      # взаємна автентифікація (mTLS)

Протокол (JSON-рядки всередині TLS):
  {"op":"auth","username":..,"password":..}            → 200 token, session_key | 401 | 429
  {"op":"data","token":..,"seq":N,"payload":b64,"name":?,"hmac":..}
                                                       → 200 sha256, bytes | 400 bad_hmac | 401 | 409 replay | 413
  {"op":"whoami"|"admin_stats"|"logout","token":..,"seq":N,"hmac":..}
  {"op":"quit"}
"""
import argparse, hashlib, json, logging, os, re, secrets, signal, socket, ssl, sys, threading, time
from collections import Counter, defaultdict, deque
from logging.handlers import RotatingFileHandler

import bcrypt

from common import ALPN, MAX_LINE, MAX_PAYLOAD, TLS12_CIPHERS, b64d, dumps, sign, verify

FORBIDDEN_LOG_KEYS = {"password", "token", "session_key", "hmac", "payload"}
COLORS = {"INFO": "\x1b[32m", "WARNING": "\x1b[33m", "ERROR": "\x1b[31m"}
NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.\-]{0,99}$")
DUMMY_HASH = bcrypt.hashpw(b"dummy-password", bcrypt.gensalt(4))   # для вирівнювання часу відповіді


# ---------------------------------------------------------------- журнал
class JsonFormatter(logging.Formatter):
    def format(self, r):
        rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(r.created)) + f".{int(r.msecs):03d}Z",
               "level": r.levelname, "event": r.getMessage()}
        rec.update(getattr(r, "fields", {}))
        return json.dumps(rec, ensure_ascii=False)


class EventLog:
    def __init__(self, path, quiet=False):
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        self.log = logging.getLogger("lab6")
        self.log.setLevel(logging.INFO)
        self.log.handlers.clear()
        h = RotatingFileHandler(path, maxBytes=1_000_000, backupCount=5, encoding="utf-8")
        h.setFormatter(JsonFormatter())
        self.log.addHandler(h)
        self.quiet = quiet
        self.lock = threading.Lock()

    def __call__(self, level, event, **fields):
        bad = FORBIDDEN_LOG_KEYS & fields.keys()
        assert not bad, f"secret fields in log: {bad}"
        fields = {k: v for k, v in fields.items() if v is not None}
        self.log.log(level, event, extra={"fields": fields})
        if not self.quiet:
            lv = logging.getLevelName(level)
            kv = " ".join(f"{k}={v}" for k, v in fields.items())
            with self.lock:
                print(f"{time.strftime('%H:%M:%S')} {COLORS.get(lv, '')}{lv:<7}\x1b[0m "
                      f"\x1b[1m{event:<18}\x1b[0m {kv}", flush=True)


# ---------------------------------------------------------------- стан
class Lockout:
    """Після max_fails невдалих спроб за window секунд ключ (користувач чи IP) блокується на lock_s."""

    def __init__(self, max_fails, window, lock_s):
        self.max, self.window, self.lock_s = max_fails, window, lock_s
        self.fails = defaultdict(deque)
        self.until = {}
        self.mu = threading.Lock()

    def retry_after(self, keys):
        now = time.monotonic()
        with self.mu:
            return max([int(self.until[k] - now) + 1 for k in keys if self.until.get(k, 0) > now] or [0])

    def fail(self, keys):
        now, locked = time.monotonic(), []
        with self.mu:
            for k in keys:
                q = self.fails[k]
                q.append(now)
                while q and now - q[0] > self.window:
                    q.popleft()
                if len(q) >= self.max:
                    self.until[k] = now + self.lock_s
                    q.clear()
                    locked.append(k)
        return locked

    def success(self, keys):
        with self.mu:
            for k in keys:
                self.fails.pop(k, None)

    def active(self):
        now = time.monotonic()
        with self.mu:
            return sorted(k for k, t in self.until.items() if t > now)


class Session:
    def __init__(self, user, role, ttl, conn_id):
        self.user, self.role, self.conn_id = user, role, conn_id
        self.token = secrets.token_urlsafe(24)
        self.key = secrets.token_bytes(32)          # ключ HMAC – окремий для кожної сесії
        self.expires = time.monotonic() + ttl
        self.last_seq = 0


class Server:
    def __init__(self, a):
        self.a = a
        self.ev = EventLog(a.log, a.quiet)
        with open(a.users, encoding="utf-8") as f:
            self.users = json.load(f)
        self.lockout = Lockout(a.max_fails, a.fail_window, a.lock_seconds)
        self.sessions = {}
        self.mu = threading.Lock()
        self.stats = Counter()
        self.started = time.time()
        self.ctx = self.make_context()
        self.conn_seq = 0
        self.stop = threading.Event()

    # ---------------------------------------------------- TLS
    def make_context(self):
        a = self.a
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_ciphers(TLS12_CIPHERS)                      # TLS 1.2: лише ECDHE + AEAD (PFS)
        ctx.options |= ssl.OP_NO_COMPRESSION | ssl.OP_CIPHER_SERVER_PREFERENCE | ssl.OP_NO_RENEGOTIATION
        ctx.load_cert_chain(a.cert, a.key)
        ctx.set_alpn_protocols([ALPN])
        if a.ca:
            ctx.load_verify_locations(a.ca)
        ctx.verify_mode = ssl.CERT_REQUIRED if a.require_client_cert else ssl.CERT_NONE

        def sni(sslsock, server_name, _ctx):
            sslsock.lab6_sni = server_name
        ctx.sni_callback = sni
        return ctx

    def cert_info(self):
        try:
            from cryptography import x509
            from cryptography.hazmat.primitives import hashes
            c = x509.load_pem_x509_certificate(open(self.a.cert, "rb").read())
            return (c.subject.rfc4514_string(), c.not_valid_after_utc.strftime("%Y-%m-%d"),
                    c.fingerprint(hashes.SHA256()).hex()[:16])
        except Exception:
            return ("?", "?", "?")

    # ---------------------------------------------------- цикл
    def serve(self):
        a = self.a
        fam = socket.AF_INET6 if ":" in a.host else socket.AF_INET
        ls = socket.socket(fam, socket.SOCK_STREAM)
        ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ls.bind((a.host, a.port))
        ls.listen(64)
        ls.settimeout(0.5)
        subj, exp, fp = self.cert_info()
        print(f"\x1b[1mTLS-сервер ЛР6\x1b[0m  {a.host}:{ls.getsockname()[1]}  ({ssl.OPENSSL_VERSION})")
        print(f"  сертифікат: {subj}, до {exp}, SHA-256 {fp}…")
        print(f"  протоколи: TLS 1.2–1.3; TLS 1.2 шифри: {TLS12_CIPHERS}")
        print(f"  mTLS: {'обов’язковий клієнтський сертифікат' if a.require_client_cert else 'вимкнено'}; "
              f"користувачів: {len(self.users)}; TTL токена {a.token_ttl} с; блокування після "
              f"{a.max_fails} помилок / {a.fail_window} с на {a.lock_seconds} с")
        print(f"  журнал: {a.log} (JSON Lines, ротація 1 МБ × 5)", flush=True)
        self.ev(logging.INFO, "server.start", addr=f"{a.host}:{ls.getsockname()[1]}",
                mtls=a.require_client_cert, tls_min="TLSv1.2", users=len(self.users))
        if a.port_file:
            with open(a.port_file, "w") as f:
                f.write(str(ls.getsockname()[1]))
        while not self.stop.is_set():
            try:
                cs, addr = ls.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self.mu:
                self.conn_seq += 1
                cid = self.conn_seq
            threading.Thread(target=self.handle, args=(cs, addr, cid), daemon=True).start()
        ls.close()
        self.ev(logging.INFO, "server.stop", uptime_s=round(time.time() - self.started, 1),
                conns=self.stats["conn"])

    # ---------------------------------------------------- з'єднання
    def handle(self, raw, addr, cid):
        peer = f"{addr[0]}:{addr[1]}"
        ip = addr[0]
        t0 = time.monotonic()
        self.stats["conn"] += 1
        self.ev(logging.INFO, "conn.open", conn=cid, peer=peer)
        raw.settimeout(self.a.handshake_timeout)
        sess = None
        try:
            try:
                tls = self.ctx.wrap_socket(raw, server_side=True, do_handshake_on_connect=False)
                tls.do_handshake()
            except (ssl.SSLError, OSError, socket.timeout) as e:
                self.stats["tls_fail"] += 1
                reason = (getattr(e, "reason", None) or type(e).__name__)
                if isinstance(e, socket.timeout):
                    reason = "HANDSHAKE_TIMEOUT"
                self.ev(logging.WARNING, "tls.fail", conn=cid, peer=peer, reason=reason,
                        detail=str(e)[:160])
                return
            cipher = tls.cipher()
            cert = tls.getpeercert() if self.a.require_client_cert else None
            client_cn = None
            if cert:
                client_cn = dict(x[0] for x in cert.get("subject", ())).get("commonName")
            self.stats["tls_ok"] += 1
            self.ev(logging.INFO, "tls.handshake", conn=cid, peer=peer, tls=tls.version(), cipher=cipher[0],
                    bits=cipher[2], alpn=tls.selected_alpn_protocol(), sni=getattr(tls, "lab6_sni", None),
                    client_cn=client_cn, ms=round((time.monotonic() - t0) * 1000, 1))
            tls.settimeout(self.a.idle_timeout)
            rf = tls.makefile("rb")

            def send(obj):
                tls.sendall(dumps(sign(sess.key, obj) if sess else obj))

            while True:
                line = rf.readline(MAX_LINE + 1)
                if not line:
                    break
                if len(line) > MAX_LINE:
                    send({"code": 413, "err": "too_large"})
                    self.ev(logging.WARNING, "req.too_large", conn=cid, peer=peer, bytes=len(line))
                    break
                try:
                    msg = json.loads(line)
                    assert isinstance(msg, dict)
                except Exception:
                    send({"code": 400, "err": "bad_json"})
                    self.ev(logging.WARNING, "req.bad_json", conn=cid, peer=peer, bytes=len(line))
                    continue
                op = msg.get("op")
                if op == "quit":
                    send({"code": 200, "bye": True})
                    break
                if op == "auth":
                    sess = self.do_auth(msg, sess, send, cid, peer, ip)
                    continue
                if op not in ("data", "whoami", "admin_stats", "logout"):
                    send({"code": 400, "err": "unsupported_op"})
                    self.ev(logging.WARNING, "req.unsupported_op", conn=cid, peer=peer, op=str(op)[:32])
                    continue
                if not self.check_request(msg, sess, send, cid, peer, op):
                    continue
                if op == "data":
                    self.do_data(msg, sess, send, cid, peer)
                elif op == "whoami":
                    send({"code": 200, "re_seq": msg["seq"], "user": sess.user, "role": sess.role,
                          "expires_in": int(sess.expires - time.monotonic())})
                elif op == "admin_stats":
                    if sess.role != "admin":
                        send({"code": 403, "re_seq": msg["seq"], "err": "forbidden"})
                        self.ev(logging.WARNING, "acl.denied", conn=cid, peer=peer, user=sess.user,
                                role=sess.role, op=op, code=403)
                        continue
                    with self.mu:
                        active = len(self.sessions)
                    st = {"active_sessions": active, "users": len(self.users), "locked": self.lockout.active(),
                          "uptime_s": int(time.time() - self.started), **dict(self.stats)}
                    send({"code": 200, "re_seq": msg["seq"], "stats": st})
                    self.ev(logging.INFO, "admin.stats", conn=cid, peer=peer, user=sess.user, code=200)
                elif op == "logout":
                    send({"code": 200, "re_seq": msg["seq"], "bye": True})
                    self.ev(logging.INFO, "auth.logout", conn=cid, peer=peer, user=sess.user)
                    self.drop(sess)
                    sess = None
        except socket.timeout:
            self.ev(logging.WARNING, "conn.idle_timeout", conn=cid, peer=peer)
        except (ssl.SSLError, OSError) as e:
            self.ev(logging.ERROR, "conn.error", conn=cid, peer=peer, err=type(e).__name__,
                    detail=(getattr(e, "reason", None) or str(e))[:160])
        finally:
            if sess:
                self.drop(sess)
            try:
                raw.close()
            except OSError:
                pass
            self.ev(logging.INFO, "conn.closed", conn=cid, peer=peer, duration_ms=round((time.monotonic() - t0) * 1000))

    def drop(self, sess):
        with self.mu:
            self.sessions.pop(sess.token, None)

    # ---------------------------------------------------- автентифікація
    def do_auth(self, msg, sess, send, cid, peer, ip):
        user = str(msg.get("username", ""))[:64]
        pwd = str(msg.get("password", ""))
        keys = [f"user:{user}", f"ip:{ip}"]
        wait = self.lockout.retry_after(keys)
        if wait:
            send({"code": 429, "err": "locked", "retry_after": wait})
            self.stats["auth_blocked"] += 1
            self.ev(logging.WARNING, "auth.blocked", conn=cid, peer=peer, user=user, code=429, retry_after=wait)
            return sess
        rec = self.users.get(user)
        ok = bcrypt.checkpw(pwd.encode()[:72], (rec["hash"] if rec else DUMMY_HASH.decode()).encode()) and rec
        if not ok:
            self.stats["auth_fail"] += 1
            send({"code": 401, "err": "invalid_credentials"})
            self.ev(logging.WARNING, "auth.fail", conn=cid, peer=peer, user=user, code=401,
                    reason="unknown_user" if not rec else "bad_password")
            for k in self.lockout.fail(keys):
                self.ev(logging.ERROR, "auth.locked", conn=cid, peer=peer, key=k, lock_seconds=self.a.lock_seconds)
            return sess
        self.lockout.success(keys)
        if sess:
            self.drop(sess)
        sess = Session(user, rec["role"], self.a.token_ttl, cid)
        with self.mu:
            self.sessions[sess.token] = sess
        self.stats["auth_ok"] += 1
        send({"code": 200, "token": sess.token, "session_key": sess.key.hex(), "role": sess.role,
              "ttl": self.a.token_ttl})      # відповідь ще без HMAC: ключ щойно створено
        self.ev(logging.INFO, "auth.ok", conn=cid, peer=peer, user=user, role=sess.role, code=200)
        return sess

    def check_request(self, msg, sess, send, cid, peer, op):
        tok = msg.get("token")
        if not sess:
            send({"code": 401, "err": "auth_required" if not tok else "invalid_token"})
            self.ev(logging.WARNING, "data.invalid_token", conn=cid, peer=peer, op=op, code=401,
                    reason="no_session")
            return False
        if not isinstance(tok, str) or not secrets.compare_digest(tok, sess.token):
            send({"code": 401, "err": "invalid_token"})
            self.ev(logging.WARNING, "data.invalid_token", conn=cid, peer=peer, user=sess.user, op=op, code=401)
            return False
        if time.monotonic() > sess.expires:
            send({"code": 401, "err": "token_expired"})
            self.ev(logging.WARNING, "data.token_expired", conn=cid, peer=peer, user=sess.user, op=op, code=401)
            self.drop(sess)
            return False
        if not verify(sess.key, msg):
            self.stats["bad_hmac"] += 1
            send({"code": 400, "err": "bad_hmac"})
            self.ev(logging.ERROR, "data.bad_hmac", conn=cid, peer=peer, user=sess.user, op=op, code=400)
            return False
        seq = msg.get("seq")
        if not isinstance(seq, int) or seq <= sess.last_seq:
            send({"code": 409, "err": "replay", "last_seq": sess.last_seq})
            self.ev(logging.ERROR, "data.replay", conn=cid, peer=peer, user=sess.user, op=op, code=409,
                    seq=seq, last_seq=sess.last_seq)
            return False
        sess.last_seq = seq
        return True

    # ---------------------------------------------------- дані
    def do_data(self, msg, sess, send, cid, peer):
        try:
            data = b64d(msg.get("payload", ""))
        except Exception:
            send({"code": 400, "re_seq": msg["seq"], "err": "bad_payload"})
            self.ev(logging.WARNING, "data.bad_payload", conn=cid, peer=peer, user=sess.user, code=400)
            return
        if len(data) > MAX_PAYLOAD:
            send({"code": 413, "re_seq": msg["seq"], "err": "too_large", "limit": MAX_PAYLOAD})
            self.ev(logging.WARNING, "data.too_large", conn=cid, peer=peer, user=sess.user, bytes=len(data), code=413)
            return
        name = msg.get("name")
        digest = hashlib.sha256(data).hexdigest()
        saved = None
        if name is not None:
            if not isinstance(name, str) or not NAME_RE.fullmatch(name) or ".." in name:
                send({"code": 400, "re_seq": msg["seq"], "err": "bad_name"})
                self.ev(logging.ERROR, "data.bad_name", conn=cid, peer=peer, user=sess.user, code=400,
                        name=str(name)[:80])
                return
            d = os.path.join(self.a.upload_dir, sess.user)
            os.makedirs(d, exist_ok=True)
            saved = os.path.join(d, name)
            with open(saved, "wb") as f:
                f.write(data)
        self.stats["data_ok"] += 1
        self.stats["bytes_in"] += len(data)
        resp = {"code": 200, "re_seq": msg["seq"], "bytes": len(data), "sha256": digest}
        if saved:
            resp["saved"] = os.path.relpath(saved)
        elif len(data) <= 4096:
            try:
                resp["echo"] = data.decode()
            except UnicodeDecodeError:
                pass
        send(resp)
        self.ev(logging.INFO, "data.ok", conn=cid, peer=peer, user=sess.user, seq=msg["seq"], bytes=len(data),
                sha256=digest[:16], file=name, code=200)


def main():
    ap = argparse.ArgumentParser(description="TLS-сервер ЛР6")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8443)
    ap.add_argument("--cert", default="certs/server.crt")
    ap.add_argument("--key", default="certs/server.key")
    ap.add_argument("--ca", default="certs/ca.crt", help="CA для перевірки клієнтських сертифікатів (mTLS)")
    ap.add_argument("--require-client-cert", action="store_true")
    ap.add_argument("--users", default="users.json")
    ap.add_argument("--log", default="logs/server.jsonl")
    ap.add_argument("--upload-dir", default="uploads")
    ap.add_argument("--token-ttl", type=int, default=300)
    ap.add_argument("--max-fails", type=int, default=5)
    ap.add_argument("--fail-window", type=int, default=60)
    ap.add_argument("--lock-seconds", type=int, default=60)
    ap.add_argument("--handshake-timeout", type=float, default=10)
    ap.add_argument("--idle-timeout", type=float, default=60)
    ap.add_argument("--port-file", help=argparse.SUPPRESS)
    ap.add_argument("--quiet", action="store_true")
    a = ap.parse_args()
    srv = Server(a)
    signal.signal(signal.SIGTERM, lambda *_: srv.stop.set())
    try:
        srv.serve()
    except KeyboardInterrupt:
        srv.stop.set()
        srv.ev(logging.INFO, "server.stop", uptime_s=round(time.time() - srv.started, 1), conns=srv.stats["conn"])


if __name__ == "__main__":
    main()
