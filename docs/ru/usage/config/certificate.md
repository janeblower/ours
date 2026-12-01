[English](../../../usage/config/certificate.md) | Русский

# `certificate` — корневые сертификаты

Хранилище доверенных корневых сертификатов, по которому TLS-клиенты (выходы, DoT/DoH, пробы
групп, загрузки rule-set'ов и подписок) проверяют серверы.

```yaml
certificate:
  store: mozilla
  certificate_path:
    - corp-ca.pem
```

| Поле | Смысл |
|---|---|
| `store` | Базовый набор: `system` (по умолчанию) — системное хранилище; `mozilla` — встроенный набор Mozilla; `chrome` — встроенный набор Chrome; `none` — пустой |
| `certificate` | Дополнительные сертификаты PEM прямо в конфигурации (строка или список) |
| `certificate_path` | Файлы PEM с дополнительными сертификатами |
| `certificate_directory_path` | Каталоги с файлами PEM |

Дополнительные сертификаты добавляются к базовому набору. Без секции используется системное
хранилище. Файлы и каталоги перечитываются, когда меняются.

Системное хранилище — файл `SSL_CERT_FILE` и каталоги `SSL_CERT_DIR` (через `:`), если задана хотя
бы одна из переменных; иначе первый найденный набор в обычных местах
(`/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem`,
`/etc/ssl/cert.pem` и другие, как ищет OpenSSL) плюс каталоги `/etc/ssl/certs`, `/etc/pki/tls/certs`
и `/etc/security/certificates`. Оно читается один раз, при первой проверке, которой нужно.

Свои настройки проверки у конкретного соединения (`insecure`, `certificate`, закрепление ключа)
задаются в блоке [tls](../blocks/tls.md).
