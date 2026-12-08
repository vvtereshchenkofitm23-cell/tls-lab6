# ЛР №6 — Безпечний клієнт-серверний застосунок з SSL/TLS

Виконав: Терещенко Валентин Володимирович, група БІКСб12340.д

TLS-сервер і TLS-клієнт на Python (`ssl`, `socket`, `bcrypt`, `cryptography`):

- **TLS 1.3** (допускається TLS 1.2 лише з ECDHE + AES-GCM / ChaCha20-Poly1305), власний CA (ECDSA P-384),
  сертифікат сервера ECDSA P-256 з SAN, опційний **mTLS** (`--require-client-cert`), ALPN `lab6/1`;
- клієнт перевіряє ланцюжок сертифікатів та ім'я хоста (перевірку не вимкнено), виводить параметри сесії;
- автентифікація логін/пароль (bcrypt, cost 12), ролі `user`/`admin`, токен сесії з TTL, прив'язаний до з'єднання;
- цілісність повідомлень: HMAC-SHA256 з окремим ключем на сесію + лічильник `seq` (захист від повтору),
  підписані відповіді сервера, SHA-256 переданих даних;
- блокування після 5 невдалих входів за 60 с (користувач та IP) на 60 с, коди 200/400/401/403/409/413/429;
- журнал **JSON Lines** (`logs/server.jsonl`, ротація 1 МБ × 5), без паролів, токенів і ключів;
- `analyze_logs.py` — статистика, фільтри, виявлення аномалій, звіт Markdown про надійність з'єднання.

## Запуск

```bash
pip install -r requirements.txt
python scripts/gencerts.py                 # certs/: CA, server, client (+ certs/test/ – прострочений, MITM, сторонній клієнт)
python scripts/manage_users.py demo        # alice/user: Alice-TLS-2026, bob/admin: Bob-Admin-2026!  (лише демо)
python scripts/manage_users.py add carol   # власний користувач, пароль через getpass

python server.py                           # 127.0.0.1:8443, certs/server.crt
python client.py --user alice --msg "hello TLS"          # пароль запитується
python client.py --user alice --file data/test.txt
python client.py --user bob --op admin_stats
python analyze_logs.py --report reports/log_report.md
python -m pytest -v                        # 13 автотестів
```

Мережевий запуск: `python scripts/gencerts.py --san-ip <IP сервера>`, `python server.py --host 0.0.0.0`,
на клієнт скопіювати лише `certs/ca.crt` (і `client.crt/key` для mTLS), `client.py --host <IP> --server-name <IP>`.

## Негативні сценарії клієнта

| Параметр | Що перевіряється | Очікувано |
|---|---|---|
| `--password wrong` | невірний пароль | 401 `invalid_credentials` |
| `--attempts 7` | перебір паролів | 401 ×5, далі 429 `locked` |
| `--tamper` | зміна даних після HMAC | 400 `bad_hmac` |
| `--replay` | повторна відправка повідомлення | 409 `replay` |
| `--bad-token` | чужий токен | 401 `invalid_token` |
| `--op admin_stats` (user) | підвищення привілеїв | 403 `forbidden` |
| `--wait 8` (сервер `--token-ttl 5`) | строк дії токена | 401 `token_expired` |
| `--no-ca` / `--server-name wrong.example.com` | недовірений CA / невідповідність SAN | TLS FAIL |
| `--tls-max 1.1` / `--plain` | застарілий протокол / без TLS | відмова сервера |

`tools/sniff.py` (root, Linux) перехоплює трафік на `lo` і показує, що в TLS-сесії видно лише TLS-записи
(ClientHello з SNI, ServerHello з групою обміну ключами), а пароль у відкритому вигляді відсутній.

## Структура

```
server.py            TLS-сервер (потоки, автентифікація, ACL, HMAC, блокування, журнал)
client.py            TLS-клієнт (CLI + клас LabClient)
common.py            протокол: канонічний JSON, HMAC, base64
analyze_logs.py      аналізатор журналу
scripts/gencerts.py  PKI (cryptography)
scripts/manage_users.py  користувачі (bcrypt)
tools/sniff.py       сніфер для демонстрації шифрування трафіку
tests/test_lab6.py   pytest
data/test.txt        тестовий файл
examples/            журнал і звіт аналізатора з демонстраційного запуску (без секретів)
```

Приватні ключі, `users.json`, журнали та завантажені файли до репозиторію не входять (`.gitignore`).
