#!/usr/bin/env python3
"""Керування обліковими записами (users.json): bcrypt-хеші, ролі.

    python scripts/manage_users.py add alice --role user      # пароль запитується двічі (getpass)
    python scripts/manage_users.py passwd alice
    python scripts/manage_users.py del alice
    python scripts/manage_users.py list
    python scripts/manage_users.py demo                       # alice/user та bob/admin з демо-паролями з README

Паролі у відкритому вигляді не зберігаються. Вартість bcrypt – 12 (2^12 раундів),
для автотестів можна зменшити змінною BCRYPT_ROUNDS.
"""
import argparse, getpass, json, os, re, sys
import bcrypt

ROUNDS = int(os.environ.get("BCRYPT_ROUNDS", "12"))
ROLES = ("user", "admin")
DEMO = {"alice": ("Alice-TLS-2026", "user"), "bob": ("Bob-Admin-2026!", "admin")}


def check_policy(pw):
    if len(pw) < 10 or not re.search(r"[A-Za-zА-Яа-яІіЇїЄєҐґ]", pw) or not re.search(r"\d", pw):
        raise SystemExit("Пароль має містити щонайменше 10 символів, літери та цифри")


def load(path):
    if not os.path.exists(path):
        return {}
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def save(path, users):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(users, f, ensure_ascii=False, indent=2)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def hash_pw(pw):
    return bcrypt.hashpw(pw.encode(), bcrypt.gensalt(ROUNDS)).decode()


def ask():
    p1 = getpass.getpass("Новий пароль: ")
    check_policy(p1)
    if getpass.getpass("Повторіть пароль: ") != p1:
        raise SystemExit("Паролі не збігаються")
    return p1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--file", default="users.json")
    sp = ap.add_subparsers(dest="cmd", required=True)
    a = sp.add_parser("add"); a.add_argument("user"); a.add_argument("--role", choices=ROLES, default="user")
    sp.add_parser("passwd").add_argument("user")
    sp.add_parser("del").add_argument("user")
    sp.add_parser("list")
    sp.add_parser("demo")
    a = ap.parse_args()
    users = load(a.file)
    if a.cmd == "add":
        if not re.fullmatch(r"[a-z][a-z0-9_.-]{2,31}", a.user):
            raise SystemExit("Логін: 3–32 символи, латинські малі літери, цифри, _ . -")
        if a.user in users:
            raise SystemExit("Користувач вже існує")
        users[a.user] = {"hash": hash_pw(ask()), "role": a.role}
    elif a.cmd == "passwd":
        if a.user not in users:
            raise SystemExit("Немає такого користувача")
        users[a.user]["hash"] = hash_pw(ask())
    elif a.cmd == "del":
        users.pop(a.user, None)
    elif a.cmd == "demo":
        for u, (pw, role) in DEMO.items():
            users[u] = {"hash": hash_pw(pw), "role": role}
    if a.cmd != "list":
        save(a.file, users)
    for u, r in users.items():
        print(f"  {u:<10} role={r['role']:<6} {r['hash'][:29]}…")


if __name__ == "__main__":
    main()
