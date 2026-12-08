# Звіт аналізу журналу TLS-сервера ЛР6

Файли: logs/server.jsonl  
Період: 2026-12-08T19:03:52.096Z – 2026-12-08T19:06:29.305Z; записів: 144

## Статистика подій

| Подія | Кількість |
|---|---|
| acl.denied | 1 |
| admin.stats | 1 |
| auth.blocked | 3 |
| auth.fail | 6 |
| auth.locked | 2 |
| auth.logout | 10 |
| auth.ok | 11 |
| conn.closed | 30 |
| conn.open | 30 |
| data.bad_hmac | 1 |
| data.invalid_token | 1 |
| data.ok | 5 |
| data.replay | 1 |
| data.token_expired | 2 |
| server.start | 5 |
| server.stop | 5 |
| tls.fail | 9 |
| tls.handshake | 21 |

## TLS

- версії: {'TLSv1.3': 20, 'TLSv1.2': 1}
- шифри: {'TLS_AES_256_GCM_SHA384': 20, 'ECDHE-ECDSA-AES256-GCM-SHA384': 1}
- клієнтські сертифікати (mTLS): {'lab6-client-valentyn': 1}
- збої: {'TLSV1_ALERT_UNKNOWN_CA': 2, 'SSLV3_ALERT_BAD_CERTIFICATE': 1, 'UNSUPPORTED_PROTOCOL': 1, 'WRONG_VERSION_NUMBER': 2, 'SSLV3_ALERT_CERTIFICATE_EXPIRED': 1, 'PEER_DID_NOT_RETURN_A_CERTIFICATE': 1, 'CERTIFICATE_VERIFY_FAILED': 1}

## Автентифікація

- успішні: {'alice': 8, 'bob': 2, 'carol': 1}
- невдалі за користувачем: {'alice': 1, 'bob': 5}
- невдалі за IP: {'127.0.0.1': 6}
- блокувань: 2, відхилено під час блокування: 3

## Коди відповідей

{200: 17, 400: 1, 401: 9, 403: 1, 409: 1, 429: 3}

## Нетипові випадки

| Рівень | Подія | Деталі |
|---|---|---|
| HIGH | Збої TLS – сертифікат сервера відхилено клієнтом: 4 | TLSV1_ALERT_UNKNOWN_CA×2, SSLV3_ALERT_BAD_CERTIFICATE×1, SSLV3_ALERT_CERTIFICATE_EXPIRED×1 |
| MEDIUM | Збої TLS – застарілий протокол / шифри: 1 | UNSUPPORTED_PROTOCOL×1 |
| MEDIUM | Збої TLS – з'єднання без TLS: 2 | WRONG_VERSION_NUMBER×2 |
| HIGH | Збої TLS – помилка взаємної автентифікації (mTLS): 2 | PEER_DID_NOT_RETURN_A_CERTIFICATE×1, CERTIFICATE_VERIFY_FAILED×1 |
| HIGH | Можливий перебір паролів з 127.0.0.1: серія з 5 невдалих входів | користувачі bob; 19:06:05–19:06:07 UTC |
| HIGH | Блокування user:bob на 60 с | з 127.0.0.1 о 19:06:07 |
| HIGH | Блокування ip:127.0.0.1 на 60 с | з 127.0.0.1 о 19:06:07 |
| MEDIUM | Спроби входу під час блокування: 3 (код 429) | bob |
| HIGH | Порушення цілісності: HMAC не збігся | user=alice з 127.0.0.1 о 19:04:13 |
| HIGH | Атака повтору: seq=1 ≤ 1 | user=alice з 127.0.0.1 о 19:04:17 |
| MEDIUM | Недійсний токен | user=alice з 127.0.0.1 о 19:04:22 |
| MEDIUM | Прострочений токен | user=bob з 127.0.0.1 о 19:06:01 |
| MEDIUM | Прострочений токен | user=bob з 127.0.0.1 о 19:06:01 |
| HIGH | Спроба підвищення привілеїв: alice (role=user) → admin_stats | з 127.0.0.1 о 19:04:27 |

## Висновок про надійність з'єднання

- Успішних TLS-рукостискань 21 з 30 спроб; усі невдалі спроби мають пояснену причину й завершились до обміну даними прикладного рівня.
- Версії протоколу: TLSv1.3 – 20, TLSv1.2 – 1; застарілі версії (≤ TLS 1.1) у встановлених сесіях відсутні.
- Шифронабори: TLS_AES_256_GCM_SHA384 – 20, ECDHE-ECDSA-AES256-GCM-SHA384 – 1 – усі AEAD з PFS (ECDHE).
- Усі 9 спроб порушення цілісності, повтору, використання недійсних токенів, привілеїв та входу під час блокування відхилено сервером з кодами 400/401/403/409/429; нетипові події виявлено аналізатором.
- Час рукостискання: медіана 3.7 мс, максимум 7.5 мс.
