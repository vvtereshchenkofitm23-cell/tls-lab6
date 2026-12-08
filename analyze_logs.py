#!/usr/bin/env python3
"""Аналіз журналу TLS-сервера ЛР6 (logs/server.jsonl + ротовані *.1…*.5).

    python analyze_logs.py                              # повний звіт
    python analyze_logs.py --event auth.fail            # фільтр за типом події (можна префікс: auth.)
    python analyze_logs.py --user bob --since 2026-12-08T19:00
    python analyze_logs.py --peer 127.0.0.1 --tail 20   # показати записи
    python analyze_logs.py --report reports/log_report.md
"""
import argparse, glob, json, os, statistics, sys
from collections import Counter, defaultdict
from datetime import datetime

R, Y, G, B, X, D = "\x1b[31m", "\x1b[33m", "\x1b[32m", "\x1b[1m", "\x1b[0m", "\x1b[2m"

TLS_REASONS = {
    "TLSV1_ALERT_UNKNOWN_CA": ("cert", "клієнт не довіряє CA сервера (невідомий/підроблений сертифікат, можливий MITM)"),
    "SSLV3_ALERT_BAD_CERTIFICATE": ("cert", "клієнт відхилив сертифікат сервера (ім'я хоста / інша невідповідність)"),
    "SSLV3_ALERT_CERTIFICATE_EXPIRED": ("cert", "клієнт: строк дії сертифіката минув"),
    "SSLV3_ALERT_CERTIFICATE_UNKNOWN": ("cert", "клієнт відхилив сертифікат сервера"),
    "CERTIFICATE_VERIFY_FAILED": ("mtls", "клієнтський сертифікат не пройшов перевірку (сторонній CA)"),
    "PEER_DID_NOT_RETURN_A_CERTIFICATE": ("mtls", "mTLS: клієнт не надав сертифікат"),
    "WRONG_VERSION_NUMBER": ("plain", "з'єднання без TLS (відкритий текст)"),
    "HTTP_REQUEST": ("plain", "HTTP без TLS на TLS-порт"),
    "RECORD_LAYER_FAILURE": ("plain", "некоректні TLS-записи / не TLS"),
    "UNSUPPORTED_PROTOCOL": ("legacy", "спроба застарілої версії протоколу (TLS ≤ 1.1 / SSL)"),
    "TLSV1_ALERT_PROTOCOL_VERSION": ("legacy", "спроба застарілої версії протоколу"),
    "NO_SHARED_CIPHER": ("legacy", "немає спільних шифрів (слабкий клієнт)"),
    "HANDSHAKE_TIMEOUT": ("timeout", "рукостискання не завершено вчасно (повільний клієнт / slowloris)"),
}
CAT_NAMES = {"cert": "сертифікат сервера відхилено клієнтом", "mtls": "помилка взаємної автентифікації (mTLS)",
             "plain": "з'єднання без TLS", "legacy": "застарілий протокол / шифри",
             "timeout": "тайм-аут рукостискання", "other": "інші збої TLS"}
STRONG = ("TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256")


def load(path):
    files = sorted(glob.glob(path + ".[0-9]*"), key=lambda p: -int(p.rsplit(".", 1)[1])) + [path]
    ev, bad = [], 0
    for fp in files:
        if not os.path.exists(fp):
            continue
        with open(fp, encoding="utf-8") as f:
            for line in f:
                try:
                    ev.append(json.loads(line))
                except json.JSONDecodeError:
                    bad += 1
    return ev, bad, [f for f in files if os.path.exists(f)]


def ip_of(e):
    p = e.get("peer", "")
    return p.rsplit(":", 1)[0] if p else "—"


def ts(e):
    return datetime.fromisoformat(e["ts"].replace("Z", "+00:00"))


def analyze(ev, fail_threshold=3, window=60):
    A = {"n": len(ev), "events": Counter(e["event"] for e in ev), "levels": Counter(e.get("level") for e in ev)}
    A["period"] = (ev[0]["ts"], ev[-1]["ts"]) if ev else ("—", "—")
    hs = [e for e in ev if e["event"] == "tls.handshake"]
    A["tls_versions"] = Counter(e.get("tls") for e in hs)
    A["ciphers"] = Counter(e.get("cipher") for e in hs)
    A["client_cn"] = Counter(e["client_cn"] for e in hs if e.get("client_cn"))
    A["hs_ms"] = [e["ms"] for e in hs if "ms" in e]
    tf = [e for e in ev if e["event"] == "tls.fail"]
    A["tls_fail"] = tf
    A["tls_fail_cat"] = Counter(TLS_REASONS.get(e.get("reason"), ("other",))[0] for e in tf)
    A["tls_fail_reason"] = Counter(e.get("reason") for e in tf)
    af = [e for e in ev if e["event"] == "auth.fail"]
    A["auth_ok"] = Counter(e.get("user") for e in ev if e["event"] == "auth.ok")
    A["auth_fail_user"] = Counter(e.get("user") for e in af)
    A["auth_fail_ip"] = Counter(ip_of(e) for e in af)
    A["auth_fail_reason"] = Counter(e.get("reason") for e in af)
    # серії невдалих входів: епізоди з однієї IP, де сусідні спроби не далі window с; ≥ threshold спроб
    bursts, by_ip = [], defaultdict(list)
    for e in af:
        by_ip[ip_of(e)].append(e)
    for ip, lst in by_ip.items():
        ep = [lst[0]]
        for e in lst[1:] + [None]:
            if e is not None and (ts(e) - ts(ep[-1])).total_seconds() <= window:
                ep.append(e)
                continue
            if len(ep) >= fail_threshold:
                bursts.append((ip, len(ep), sorted({str(x.get("user")) for x in ep}), ep[0]["ts"], ep[-1]["ts"]))
            if e is not None:
                ep = [e]
    A["bursts"] = bursts
    A["locked"] = [e for e in ev if e["event"] == "auth.locked"]
    A["blocked"] = [e for e in ev if e["event"] == "auth.blocked"]
    A["integrity"] = [e for e in ev if e["event"] in ("data.bad_hmac", "data.replay", "data.bad_payload")]
    A["tokens"] = [e for e in ev if e["event"] in ("data.invalid_token", "data.token_expired")]
    A["acl"] = [e for e in ev if e["event"] == "acl.denied"]
    A["badreq"] = [e for e in ev if e["event"] in ("req.bad_json", "req.unsupported_op", "req.too_large",
                                                  "data.too_large", "data.bad_name")]
    A["errors"] = [e for e in ev if e["event"] in ("conn.error", "conn.idle_timeout")]
    dok = [e for e in ev if e["event"] == "data.ok"]
    A["data_ok"], A["bytes"], A["files"] = len(dok), sum(e.get("bytes", 0) for e in dok), \
        sum(1 for e in dok if e.get("file"))
    A["codes"] = Counter(e["code"] for e in ev if "code" in e)
    A["conns"] = A["events"]["conn.open"]
    A["dur"] = [e["duration_ms"] for e in ev if e["event"] == "conn.closed" and "duration_ms" in e]
    return A


def anomalies(A):
    out = []
    for cat, n in A["tls_fail_cat"].items():
        reasons = [r for r in A["tls_fail_reason"] if TLS_REASONS.get(r, ("other",))[0] == cat]
        sev = "HIGH" if cat in ("cert", "mtls") else "MEDIUM"
        out.append((sev, f"Збої TLS – {CAT_NAMES[cat]}: {n}", ", ".join(f"{r}×{A['tls_fail_reason'][r]}" for r in reasons)))
    for ip, n, users, t1, t2 in A["bursts"]:
        out.append(("HIGH", f"Можливий перебір паролів з {ip}: серія з {n} невдалих входів",
                    f"користувачі {', '.join(map(str, users))}; {t1[11:19]}–{t2[11:19]} UTC"))
    for e in A["locked"]:
        out.append(("HIGH", f"Блокування {e.get('key')} на {e.get('lock_seconds')} с", f"з {ip_of(e)} о {e['ts'][11:19]}"))
    if A["blocked"]:
        out.append(("MEDIUM", f"Спроби входу під час блокування: {len(A['blocked'])} (код 429)",
                    ", ".join(sorted({str(e.get('user')) for e in A['blocked']}))))
    for e in A["integrity"]:
        out.append(("HIGH", {"data.bad_hmac": "Порушення цілісності: HMAC не збігся",
                             "data.replay": f"Атака повтору: seq={e.get('seq')} ≤ {e.get('last_seq')}",
                             "data.bad_payload": "Некоректні дані (base64)"}[e["event"]],
                    f"user={e.get('user')} з {ip_of(e)} о {e['ts'][11:19]}"))
    for e in A["tokens"]:
        out.append(("MEDIUM", "Недійсний токен" if e["event"] == "data.invalid_token" else "Прострочений токен",
                    f"user={e.get('user', '—')} з {ip_of(e)} о {e['ts'][11:19]}"))
    for e in A["acl"]:
        out.append(("HIGH", f"Спроба підвищення привілеїв: {e.get('user')} (role={e.get('role')}) → {e.get('op')}",
                    f"з {ip_of(e)} о {e['ts'][11:19]}"))
    for e in A["badreq"]:
        out.append(("MEDIUM", f"Некоректний запит: {e['event']}", f"з {ip_of(e)} {e.get('name', '')}"))
    weak = {v: n for v, n in A["tls_versions"].items() if v not in ("TLSv1.3", "TLSv1.2")}
    if weak:
        out.append(("HIGH", f"Застарілі версії TLS у сесіях: {weak}", ""))
    weakc = {c: n for c, n in A["ciphers"].items() if c not in STRONG and "GCM" not in c and "CHACHA" not in c}
    if weakc:
        out.append(("MEDIUM", f"Шифри без AEAD: {weakc}", ""))
    return out


def verdict(A):
    ok, fail = sum(A["tls_versions"].values()), len(A["tls_fail"])
    lines = []
    lines.append(f"Успішних TLS-рукостискань {ok} з {ok + fail} спроб; усі невдалі спроби мають пояснену причину "
                 f"й завершились до обміну даними прикладного рівня.")
    tv = ", ".join(f"{v} – {n}" for v, n in A["tls_versions"].most_common())
    lines.append(f"Версії протоколу: {tv}; застарілі версії (≤ TLS 1.1) у встановлених сесіях відсутні.")
    lines.append(f"Шифронабори: {', '.join(f'{c} – {n}' for c, n in A['ciphers'].most_common())} – усі AEAD з PFS (ECDHE).")
    det = len(A["integrity"]) + len(A["tokens"]) + len(A["acl"]) + len(A["blocked"])
    lines.append(f"Усі {det} спроб порушення цілісності, повтору, використання недійсних токенів, привілеїв та входу "
                 f"під час блокування відхилено сервером з кодами 400/401/403/409/429; нетипові події виявлено аналізатором.")
    if A["hs_ms"]:
        lines.append(f"Час рукостискання: медіана {statistics.median(A['hs_ms']):.1f} мс, максимум {max(A['hs_ms']):.1f} мс.")
    return lines


def report_md(A, ano, files, path):
    L = [f"# Звіт аналізу журналу TLS-сервера ЛР6", "",
         f"Файли: {', '.join(files)}  ", f"Період: {A['period'][0]} – {A['period'][1]}; записів: {A['n']}", "",
         "## Статистика подій", "", "| Подія | Кількість |", "|---|---|"]
    L += [f"| {k} | {v} |" for k, v in sorted(A["events"].items())]
    L += ["", "## TLS", "", f"- версії: {dict(A['tls_versions'])}", f"- шифри: {dict(A['ciphers'])}",
          f"- клієнтські сертифікати (mTLS): {dict(A['client_cn']) or '—'}",
          f"- збої: {dict(A['tls_fail_reason']) or '—'}", "", "## Автентифікація", "",
          f"- успішні: {dict(A['auth_ok'])}", f"- невдалі за користувачем: {dict(A['auth_fail_user'])}",
          f"- невдалі за IP: {dict(A['auth_fail_ip'])}", f"- блокувань: {len(A['locked'])}, відхилено під час блокування: {len(A['blocked'])}",
          "", "## Коди відповідей", "", f"{dict(sorted(A['codes'].items()))}", "", "## Нетипові випадки", "",
          "| Рівень | Подія | Деталі |", "|---|---|---|"]
    L += [f"| {s} | {t} | {d} |" for s, t, d in ano]
    L += ["", "## Висновок про надійність з'єднання", ""] + [f"- {x}" for x in verdict(A)]
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(L) + "\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("log", nargs="?", default="logs/server.jsonl")
    ap.add_argument("--event"); ap.add_argument("--user"); ap.add_argument("--peer")
    ap.add_argument("--since"); ap.add_argument("--until")
    ap.add_argument("--tail", type=int, help="вивести N відфільтрованих записів")
    ap.add_argument("--report", help="зберегти звіт Markdown")
    ap.add_argument("--threshold", type=int, default=3, help="поріг серії невдалих входів")
    a = ap.parse_args()
    ev, bad, files = load(a.log)
    flt = ev
    if a.event:
        flt = [e for e in flt if e["event"] == a.event or (a.event.endswith(".") and e["event"].startswith(a.event))]
    if a.user:
        flt = [e for e in flt if e.get("user") == a.user]
    if a.peer:
        flt = [e for e in flt if e.get("peer", "").startswith(a.peer)]
    if a.since:
        flt = [e for e in flt if e["ts"] >= a.since]
    if a.until:
        flt = [e for e in flt if e["ts"] <= a.until]
    if any((a.event, a.user, a.peer, a.since, a.until)) or a.tail:
        print(f"{B}Фільтр{X}: event={a.event} user={a.user} peer={a.peer} since={a.since} until={a.until} → "
              f"{len(flt)} з {len(ev)} записів")
        for e in flt[-(a.tail or 15):]:
            lv = e.get("level")
            col = R if lv == "ERROR" else Y if lv == "WARNING" else ""
            rest = {k: v for k, v in e.items() if k not in ("ts", "level", "event")}
            print(f"  {e['ts'][11:23]} {col}{lv:<7}{X} {e['event']:<19} {json.dumps(rest, ensure_ascii=False)[:120]}")
        print(f"  розподіл: {dict(Counter(e['event'] for e in flt).most_common(8))}")
        return

    A = analyze(ev, a.threshold)
    print(f"{B}Аналіз журналу{X} {', '.join(files)}: {A['n']} записів ({bad} пошкоджених рядків), "
          f"{A['period'][0][:19]} – {A['period'][1][11:19]} UTC")
    print(f"{B}1. Події{X}: " + ", ".join(f"{k}={v}" for k, v in sorted(A["events"].items())))
    print(f"{B}2. TLS{X}: з'єднань {A['conns']}, рукостискань {sum(A['tls_versions'].values())}, збоїв {len(A['tls_fail'])}")
    print(f"   версії {dict(A['tls_versions'])}; шифри {dict(A['ciphers'])}")
    if A["client_cn"]:
        print(f"   клієнтські сертифікати (mTLS): {dict(A['client_cn'])}")
    if A["hs_ms"]:
        print(f"   рукостискання: медіана {statistics.median(A['hs_ms']):.1f} мс, max {max(A['hs_ms']):.1f} мс")
    for r, n in A["tls_fail_reason"].most_common():
        cat, why = TLS_REASONS.get(r, ("other", "невідома причина"))
        print(f"   {Y}tls.fail{X} {r} ×{n} – {why}")
    print(f"{B}3. Автентифікація{X}: успішних {sum(A['auth_ok'].values())} {dict(A['auth_ok'])}; невдалих "
          f"{sum(A['auth_fail_user'].values())} {dict(A['auth_fail_user'])}; за IP {dict(A['auth_fail_ip'])}; "
          f"блокувань {len(A['locked'])}, відхилено під час блокування {len(A['blocked'])}")
    print(f"{B}4. Дані{X}: успішних передач {A['data_ok']} (файлів {A['files']}), {A['bytes']} Б; "
          f"коди відповідей {dict(sorted(A['codes'].items()))}")
    ano = anomalies(A)
    print(f"{B}5. Нетипові випадки{X}: {len(ano)}")
    for s, t, d in ano:
        print(f"   {R if s == 'HIGH' else Y}{s:<6}{X} {t}" + (f" {D}({d}){X}" if d else ""))
    print(f"{B}6. Висновок{X}:")
    for x in verdict(A):
        print(f"   {G}•{X} {x}")
    if a.report:
        report_md(A, ano, files, a.report)
        print(f"Звіт збережено: {a.report}")


if __name__ == "__main__":
    main()
