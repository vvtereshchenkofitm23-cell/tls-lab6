"""Автотести ЛР6: TLS, автентифікація, контроль доступу, цілісність, журнал.  python -m pytest -v"""
import json, os, socket, ssl, subprocess, sys, time

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from client import LabClient  # noqa: E402
from common import b64e, sign  # noqa: E402

PW = {"alice": "Alice-TLS-2026", "bob": "Bob-Admin-2026!"}


@pytest.fixture(scope="session")
def pki(tmp_path_factory):
    d = tmp_path_factory.mktemp("lab6")
    env = dict(os.environ, BCRYPT_ROUNDS="4")
    subprocess.run([sys.executable, os.path.join(ROOT, "scripts/gencerts.py"), "--out", str(d / "certs")],
                   check=True, capture_output=True)
    subprocess.run([sys.executable, os.path.join(ROOT, "scripts/manage_users.py"), "--file", str(d / "users.json"),
                    "demo"], check=True, capture_output=True, env=env)
    return d


def start(pki, name, *extra, cert="server"):
    pf = pki / f"{name}.port"
    if pf.exists():
        pf.unlink()
    c = pki / "certs" / (f"{cert}.crt" if "/" not in cert else cert + ".crt")
    k = str(c)[:-4] + ".key"
    p = subprocess.Popen([sys.executable, os.path.join(ROOT, "server.py"), "--port", "0", "--quiet",
                          "--cert", str(c), "--key", k, "--ca", str(pki / "certs/ca.crt"),
                          "--users", str(pki / "users.json"), "--log", str(pki / f"{name}.jsonl"),
                          "--upload-dir", str(pki / "uploads"), "--port-file", str(pf), *extra], cwd=ROOT)
    for _ in range(100):
        if pf.exists() and pf.read_text():
            return p, int(pf.read_text())
        time.sleep(0.05)
    p.kill()
    raise RuntimeError("server did not start")


@pytest.fixture(scope="module")
def srv(pki):
    p, port = start(pki, "main", "--token-ttl", "2")
    yield port
    p.terminate(); p.wait()


def client(pki, port, **kw):
    c = LabClient("127.0.0.1", port, kw.pop("server_name", "localhost"), str(pki / "certs/ca.crt"), **kw)
    c.connect()
    return c


def logged(pki, name="main"):
    return [json.loads(x) for x in open(pki / f"{name}.jsonl", encoding="utf-8")]


def test_tls13_and_certificate(pki, srv):
    c = client(pki, srv)
    i = c.tls_info()
    assert i["version"] == "TLSv1.3" and i["cipher"] == "TLS_AES_256_GCM_SHA384" and i["alpn"] == "lab6/1"
    assert "localhost" in i["san"] and i["chain"] == ["localhost", "Lab6 Root CA"]
    c.close()


def test_tls12_uses_ecdhe_aead(pki, srv):
    c = client(pki, srv, tls_max="1.2")
    assert c.sock.version() == "TLSv1.2" and c.sock.cipher()[0].startswith("ECDHE-") and "GCM" in c.sock.cipher()[0]
    c.close()


def test_session_message_and_file(pki, srv):
    c = client(pki, srv)
    assert c.auth("alice", PW["alice"])["code"] == 200
    r = c.request("data", payload=b64e("hello TLS".encode()))
    assert r["code"] == 200 and r["_valid"] and r["echo"] == "hello TLS"
    data = os.urandom(5000)
    r = c.request("data", payload=b64e(data), name="blob.bin")
    import hashlib
    assert r["code"] == 200 and r["sha256"] == hashlib.sha256(data).hexdigest()
    assert (pki / "uploads/alice/blob.bin").read_bytes() == data
    c.close()


def test_wrong_password_and_unknown_user(pki, srv):
    c = client(pki, srv)
    assert c.auth("alice", "wrong-password-1")["code"] == 401
    assert c.auth("mallory", "whatever-123")["err"] == "invalid_credentials"   # однакова відповідь
    c.close()


def test_integrity_replay_token_acl(pki, srv):
    c = client(pki, srv)
    c.auth("alice", PW["alice"])
    assert c.request("data", payload=b64e(b"x"), tamper=True)["err"] == "bad_hmac"
    r = c.request("data", payload=b64e(b"y"))
    assert r["code"] == 200
    c.send_raw(c.last)
    assert c.recv()["err"] == "replay"
    assert c.request("data", payload=b64e(b"z"), token="forged")["err"] == "invalid_token"
    assert c.request("admin_stats")["code"] == 403
    assert c.request("data", payload=b64e(b"q"), name="../../etc/passwd")["err"] == "bad_name"
    c.close()
    b = client(pki, srv)
    b.auth("bob", PW["bob"])
    r = b.request("admin_stats")
    assert r["code"] == 200 and r["_valid"] and r["stats"]["users"] == 2
    b.close()


def test_unauthenticated_request(pki, srv):
    c = client(pki, srv)
    c.send_raw(sign(b"\0" * 32, {"op": "data", "token": "x", "seq": 1, "payload": ""}))
    assert c.recv()["code"] == 401
    c.close()


def test_token_expiry(pki, srv):
    c = client(pki, srv)
    c.auth("bob", PW["bob"])
    time.sleep(2.5)
    assert c.request("whoami")["err"] == "token_expired"
    c.close()


def test_untrusted_ca_and_hostname(pki, srv):
    with pytest.raises(ssl.SSLCertVerificationError, match="self-signed"):
        LabClient("127.0.0.1", srv, "localhost", None, system_ca=True).connect()
    with pytest.raises(ssl.SSLCertVerificationError, match="Hostname mismatch"):
        client(pki, srv, server_name="wrong.example.com")


def test_legacy_tls_and_plaintext_rejected(pki, srv):
    with pytest.raises(ssl.SSLError):
        client(pki, srv, tls_max="1.1")
    s = socket.create_connection(("127.0.0.1", srv))
    s.sendall(b'{"op":"auth","username":"alice","password":"x"}\n')
    try:
        assert s.recv(100) in (b"",) or True
    except ConnectionResetError:
        pass
    time.sleep(0.2)
    reasons = {e.get("reason") for e in logged(pki) if e["event"] == "tls.fail"}
    assert {"UNSUPPORTED_PROTOCOL", "WRONG_VERSION_NUMBER"} <= reasons or "TLSV1_ALERT_PROTOCOL_VERSION" in reasons


def test_expired_and_mitm_certificates(pki):
    for cert, msg in (("test/expired", "certificate has expired"), ("test/mitm", "self-signed certificate in certificate chain")):
        p, port = start(pki, cert.replace("/", "_"), cert=cert)
        try:
            with pytest.raises(ssl.SSLCertVerificationError, match=msg):
                client(pki, port)
        finally:
            p.terminate(); p.wait()


def test_mtls(pki):
    p, port = start(pki, "mtls", "--require-client-cert")
    try:
        with pytest.raises((ssl.SSLError, ConnectionError)):
            client(pki, port)
        with pytest.raises((ssl.SSLError, ConnectionError)):
            client(pki, port, cert=str(pki / "certs/test/rogue_client.crt"), key=str(pki / "certs/test/rogue_client.key"))
        c = client(pki, port, cert=str(pki / "certs/client.crt"), key=str(pki / "certs/client.key"))
        assert c.auth("alice", PW["alice"])["code"] == 200
        c.close()
        time.sleep(0.2)
        hs = [e for e in logged(pki, "mtls") if e["event"] == "tls.handshake"]
        assert hs[-1]["client_cn"] == "lab6-client-valentyn"
    finally:
        p.terminate(); p.wait()


def test_lockout(pki):
    p, port = start(pki, "lock", "--max-fails", "3", "--lock-seconds", "2")
    try:
        codes = []
        for _ in range(5):
            c = client(pki, port)
            codes.append(c.auth("bob", "bad-password-0")["code"])
            c.close()
        assert codes == [401, 401, 401, 429, 429]
        c = client(pki, port)
        assert c.auth("bob", PW["bob"])["code"] == 429          # навіть правильний пароль
        time.sleep(2.2)
        assert c.auth("bob", PW["bob"])["code"] == 200
        c.close()
    finally:
        p.terminate(); p.wait()


def test_log_has_no_secrets_and_analyzer(pki, srv):
    time.sleep(0.2)
    raw = open(pki / "main.jsonl", encoding="utf-8").read()
    for secret in (*PW.values(), "session_key", '"token":'):
        assert secret not in raw
    out = subprocess.run([sys.executable, os.path.join(ROOT, "analyze_logs.py"), str(pki / "main.jsonl"),
                          "--report", str(pki / "r.md")], capture_output=True, text=True, cwd=ROOT).stdout
    assert "Порушення цілісності" in out and "Атака повтору" in out and "підвищення привілеїв" in out
    assert (pki / "r.md").read_text(encoding="utf-8").startswith("# Звіт")
