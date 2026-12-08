#!/usr/bin/env python3
"""Генерація PKI для ЛР6: власний CA, сертифікат сервера, клієнтський сертифікат (mTLS)
та навмисно «погані» сертифікати для негативних тестів.

    python scripts/gencerts.py                    # certs/ і certs/test/
    python scripts/gencerts.py --san-ip 192.168.1.10 --san-dns lab6.local

Ключі: CA – ECDSA P-384, сервер і клієнт – ECDSA P-256, підпис SHA-384/SHA-256.
Приватні ключі записуються з правами 600 і не потрапляють у git (.gitignore).
"""
import argparse, datetime as dt, ipaddress, os
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

UTC = dt.timezone.utc


def name(cn, org="Lab6 TLS Demo", unit=None):
    attrs = [x509.NameAttribute(NameOID.COUNTRY_NAME, "UA"),
             x509.NameAttribute(NameOID.ORGANIZATION_NAME, org)]
    if unit:
        attrs.append(x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, unit))
    attrs.append(x509.NameAttribute(NameOID.COMMON_NAME, cn))
    return x509.Name(attrs)


def save_key(key, path):
    data = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.chmod(path, 0o600)


def save_cert(cert, path):
    with open(path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))


def make_ca(cn, days=3650, org="Lab6 TLS Demo"):
    key = ec.generate_private_key(ec.SECP384R1())
    now = dt.datetime.now(UTC)
    subj = name(cn, org)
    cert = (x509.CertificateBuilder().subject_name(subj).issuer_name(subj)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=days))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                         content_commitment=False, key_encipherment=False, data_encipherment=False,
                                         key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA384()))
    return key, cert


def make_leaf(ca_key, ca_cert, cn, *, server=True, dns=(), ips=(), not_before=None, days=397, unit=None):
    key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(UTC)
    nb = not_before or (now - dt.timedelta(minutes=5))
    b = (x509.CertificateBuilder().subject_name(name(cn, unit=unit)).issuer_name(ca_cert.subject)
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(nb).not_valid_after(nb + dt.timedelta(days=days))
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
         .add_extension(x509.KeyUsage(digital_signature=True, key_agreement=False, key_cert_sign=False, crl_sign=False,
                                      content_commitment=False, key_encipherment=False, data_encipherment=False,
                                      encipher_only=False, decipher_only=False), critical=True)
         .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH if server
                                               else ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False))
    sans = [x509.DNSName(d) for d in dns] + [x509.IPAddress(ipaddress.ip_address(i)) for i in ips]
    if sans:
        b = b.add_extension(x509.SubjectAlternativeName(sans), critical=False)
    return key, b.sign(ca_key, hashes.SHA384())


def describe(path, cert):
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        san_s = ", ".join(f"DNS:{v}" for v in san.get_values_for_type(x509.DNSName)) + \
            "".join(f", IP:{v}" for v in san.get_values_for_type(x509.IPAddress))
    except x509.ExtensionNotFound:
        san_s = "—"
    fp = cert.fingerprint(hashes.SHA256()).hex(":").upper()
    print(f"  {path:<24} CN={cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value:<20} "
          f"до {cert.not_valid_after_utc:%Y-%m-%d}  SAN: {san_s}")
    print(f"  {'':<24} SHA-256: {fp[:47]}…")


def main():
    ap = argparse.ArgumentParser(description="PKI для ЛР6")
    ap.add_argument("--out", default="certs")
    ap.add_argument("--san-dns", action="append", default=[], help="додаткові DNS-імена сервера")
    ap.add_argument("--san-ip", action="append", default=[], help="додаткові IP-адреси сервера")
    a = ap.parse_args()
    os.makedirs(os.path.join(a.out, "test"), exist_ok=True)
    o = lambda *p: os.path.join(a.out, *p)

    print("[1] Центр сертифікації (самопідписаний, ECDSA P-384)")
    ca_key, ca = make_ca("Lab6 Root CA")
    save_key(ca_key, o("ca.key")); save_cert(ca, o("ca.crt")); describe("certs/ca.crt", ca)

    print("[2] Сертифікат сервера (ECDSA P-256, EKU serverAuth, підписаний CA)")
    dns = ["localhost", "lab6.local"] + a.san_dns
    ips = ["127.0.0.1", "::1"] + a.san_ip
    sk, sc = make_leaf(ca_key, ca, "localhost", server=True, dns=dns, ips=ips, unit="TLS server")
    save_key(sk, o("server.key")); save_cert(sc, o("server.crt")); describe("certs/server.crt", sc)

    print("[3] Клієнтський сертифікат для mTLS (EKU clientAuth)")
    ck, cc = make_leaf(ca_key, ca, "lab6-client-valentyn", server=False, unit="TLS client")
    save_key(ck, o("client.key")); save_cert(cc, o("client.crt")); describe("certs/client.crt", cc)

    print("[4] Тестові «погані» сертифікати (certs/test/)")
    # сертифікат, строк дії якого вже минув
    ek, ec_ = make_leaf(ca_key, ca, "localhost", dns=dns, ips=ips,
                        not_before=dt.datetime.now(UTC) - dt.timedelta(days=400), days=30, unit="expired")
    save_key(ek, o("test", "expired.key")); save_cert(ec_, o("test", "expired.crt")); describe("test/expired.crt", ec_)
    # сертифікат зловмисника: власний CA, той самий CN/SAN (імітація MITM)
    rk, rca = make_ca("Lab6 Root CA", org="Evil Proxy Ltd")
    mk, mc = make_leaf(rk, rca, "localhost", dns=dns, ips=ips, unit="mitm")
    save_key(mk, o("test", "mitm.key"))
    with open(o("test", "mitm.crt"), "wb") as f:      # повний ланцюжок: leaf + rogue CA
        f.write(mc.public_bytes(serialization.Encoding.PEM) + rca.public_bytes(serialization.Encoding.PEM))
    describe("test/mitm.crt", mc)
    # клієнтський сертифікат від стороннього CA (для mTLS-тесту)
    rck, rcc = make_leaf(rk, rca, "intruder", server=False, unit="mitm")
    save_key(rck, o("test", "rogue_client.key")); save_cert(rcc, o("test", "rogue_client.crt"))
    describe("test/rogue_client.crt", rcc)
    print(f"Готово. Публічні: ca.crt, server.crt, client.crt; приватні ключі (*.key) мають права 600.")


if __name__ == "__main__":
    main()
