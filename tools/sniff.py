#!/usr/bin/env python3
"""Мінімальний сніфер TCP-трафіку (Linux, AF_PACKET, потрібні права root) – показує, що бачить
пасивний спостерігач у мережі: TLS-записи замість відкритого тексту.

    sudo python3 tools/sniff.py --port 8443 --needle Alice-TLS-2026 --seconds 15
"""
import argparse, socket, struct, time

CT = {20: "ChangeCipherSpec", 21: "Alert", 22: "Handshake", 23: "ApplicationData"}
HS = {1: "ClientHello", 2: "ServerHello", 4: "NewSessionTicket", 11: "Certificate", 12: "ServerKeyExchange",
      14: "ServerHelloDone", 16: "ClientKeyExchange"}


def sni_of(rec):
    """Ім'я сервера з ClientHello (передається відкрито до шифрування)."""
    try:
        p = 4 + 2 + 32
        p += 1 + rec[p]
        p += 2 + struct.unpack(">H", rec[p:p + 2])[0]
        p += 1 + rec[p]
        end = p + 2 + struct.unpack(">H", rec[p:p + 2])[0]
        p += 2
        while p < end:
            t, ln = struct.unpack(">HH", rec[p:p + 4])
            if t == 0:
                return rec[p + 9:p + 9 + struct.unpack(">H", rec[p + 7:p + 9])[0]].decode()
            p += 4 + ln
    except Exception:
        return None


GROUPS = {0x001D: "x25519", 0x0017: "secp256r1", 0x0018: "secp384r1", 0x11EC: "X25519MLKEM768",
          0x11EB: "SecP256r1MLKEM768", 0x0201: "MLKEM768"}


def server_hello(rec):
    """Версія та група обміну ключами з ServerHello (розширення supported_versions і key_share)."""
    try:
        p = 4 + 2 + 32
        p += 1 + rec[p]
        p += 2 + 1
        end = p + 2 + struct.unpack(">H", rec[p:p + 2])[0]
        p += 2
        ver, grp = "TLS1.2", None
        while p < end:
            t, ln = struct.unpack(">HH", rec[p:p + 4])
            if t == 43 and ln == 2:
                ver = {0x0304: "TLS1.3", 0x0303: "TLS1.2"}.get(struct.unpack(">H", rec[p + 4:p + 6])[0], "?")
            if t == 51:
                g = struct.unpack(">H", rec[p + 4:p + 6])[0]
                grp = GROUPS.get(g, hex(g))
            p += 4 + ln
        return f" {ver}" + (f" group={grp}" if grp else "")
    except Exception:
        return ""


def describe(data):
    out, p = [], 0
    while p + 5 <= len(data):
        ct, ver, ln = data[p], struct.unpack(">H", data[p + 1:p + 3])[0], struct.unpack(">H", data[p + 3:p + 5])[0]
        if ct not in CT or ver >> 8 != 3:
            return None
        body = data[p + 5:p + 5 + ln]
        d = CT[ct]
        if ct == 22 and body:
            d += f"/{HS.get(body[0], body[0])}"
            if body[0] == 1:
                s = sni_of(body)
                if s:
                    d += f" SNI={s}"
            if body[0] == 2:
                d += server_hello(body)
        out.append(f"{d}({ln})")
        p += 5 + ln
    return " + ".join(out) if out else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iface", default="lo")
    ap.add_argument("--port", type=int, default=8443)
    ap.add_argument("--needle", action="append", default=[], help="рядок, який шукаємо у трафіку")
    ap.add_argument("--seconds", type=float, default=15)
    a = ap.parse_args()
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
    s.bind((a.iface, 0))
    s.settimeout(0.5)
    print(f"Перехоплення на {a.iface}, TCP-порт {a.port}, {a.seconds:g} с …", flush=True)
    t_end, total, blob, n = time.time() + a.seconds, 0, bytearray(), 0
    seen = set()
    while time.time() < t_end:
        try:
            frame, meta = s.recvfrom(65535)
        except socket.timeout:
            continue
        if meta[2] == socket.PACKET_OUTGOING:      # на lo кожен кадр видно двічі
            continue
        eth = struct.unpack(">H", frame[12:14])[0]
        if eth == 0x0800:
            ihl = (frame[14] & 15) * 4
            if frame[23] != 6:
                continue
            src, dst = socket.inet_ntoa(frame[26:30]), socket.inet_ntoa(frame[30:34])
            tcp = 14 + ihl
        elif eth == 0x86DD:
            if frame[20] != 6:
                continue
            src, dst = socket.inet_ntop(socket.AF_INET6, frame[22:38]), socket.inet_ntop(socket.AF_INET6, frame[38:54])
            tcp = 54
        else:
            continue
        sp, dp = struct.unpack(">HH", frame[tcp:tcp + 4])
        if a.port not in (sp, dp):
            continue
        payload = frame[tcp + (frame[tcp + 12] >> 4) * 4:]
        if not payload:
            continue
        key = (sp, dp, struct.unpack(">I", frame[tcp + 4:tcp + 8])[0])
        if key in seen:
            continue
        seen.add(key)
        n += 1
        total += len(payload)
        blob += payload
        arrow = "клієнт → сервер" if dp == a.port else "сервер → клієнт"
        d = describe(payload)
        shown = d if d else "НЕ TLS: " + payload[:70].decode("utf-8", "replace").replace("\n", "⏎")
        print(f"{n:>3} {arrow} {len(payload):>5} Б  {shown[:110]}", flush=True)
    print(f"Разом: {n} сегментів з даними, {total} Б")
    for nd in a.needle:
        hit = nd.encode() in blob
        print(f"Пошук «{nd}» у перехопленому трафіку: {'ЗНАЙДЕНО у відкритому вигляді' if hit else 'не знайдено'}")


if __name__ == "__main__":
    main()
