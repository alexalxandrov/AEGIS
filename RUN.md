# Запуск AEGIS

AEGIS работает локально, без Docker. Нужны Python 3.10+ и зависимости из
`requirements.txt`.

## Первый запуск

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt

python starter.py --doctor
python starter.py --sync-local-asn
python starter.py --sync-local-intel-full
python starter.py example.com --no-llm
```

Для Windows PowerShell используйте `.venv\\Scripts\\Activate.ps1`.

После первичного заполнения ежедневное обновление выполняется так:

```bash
python starter.py --sync-local-intel
```

Команды синхронизации выполняются отдельно от сканирования. Обычный scan не
делает NVD/FIRST/IPtoASN lookup по одному запросу на каждый IP или CVE:
обогащение идёт по локальным SQLite-базам.

## Локальные базы и обновление данных

| Данные | Источник обновления | Хранение и использование |
|---|---|---|
| CVE, CVSS и CPE applicability | Официальные NVD 2.0 yearly/recent/modified bulk feeds | SQLite; CPE lookup локальный |
| EPSS score/percentile | Полный ежедневный CSV FIRST | SQLite; CVE lookup локальный |
| IP → ASN / страна / AS name | IPtoASN combined IPv4+IPv6 TSV.GZ | SQLite; диапазонный lookup локальный |
| Публичные IP reputation feeds | Публичные файлы IPsum, CINS Army, Feodo, Spamhaus, FireHOL, Blocklist.de и DShield | Локальный файловый cache; сопоставление локально |
| SSLBL certificate blacklist | Публичный CSV abuse.ch | Локальный cache; сопоставление с уже сохранёнными TLS fingerprints |
| Government advisories | CISA KEV, CISA alerts, публичные NSA advisories и CIA FOIA catalogue | Публичные выгрузки; локальное evidence |

Синхронизация снимков:

```bash
python starter.py --sync-local-asn
python starter.py --sync-local-intel
python starter.py --sync-local-intel-full
```

`--sync-local-intel` проверяет NVD recent/modified feeds и скачивает только
изменившиеся снимки, затем загружает ежедневный EPSS CSV. NVD публикует .meta
файлы и рекомендует сначала проверять их, а не скачивать данные без изменений.
`--sync-local-intel-full` нужен для первичного заполнения или восстановления
полной локальной базы.

Для IPtoASN используется открытая combined TSV.GZ база. Она загружается только
при явной команде sync; во время scan IP-адреса не передаются IPtoASN или другому
ASN API. Данные опубликованы под PDDL 1.0.

## Внешние источники, которые остаются

- **crt.sh / Certificate Transparency** — публичный CT lookup. Ответ сохраняется
  в persistent SQLite cache на 24 часа; при временной недоступности до 30 дней
  используется последний снимок. Это не безлимитный сервис: AEGIS не должен
  обходить его правила использования или генерировать запросы чаще кеша.
- **OSV.dev** — пакетная проверка PURL, например
  `pkg:pypi/requests@2.31.0`. API не требует ключа; актуальная документация OSV
  указывает, что rate limit сейчас не установлен. Пакеты передаются batches по
  100 как технический размер одного HTTP-запроса, но весь inventory обрабатывается
  последовательными batches.
- **DNS** — обычные DNS-запросы через настроенные системные resolver'ы или
  `AEGIS_DNS_RESOLVERS`. Здесь нет API token, но остаются стандартные правила
  использования рекурсивных DNS-серверов.
- **CISA/NSA/CIA, abuse.ch, IPsum, Spamhaus, FireHOL, Blocklist.de и DShield** —
  публичные feed-файлы, не per-asset API lookups. AEGIS кэширует их и соблюдает
  интервалы, указанные издателями. Доступность, лицензии и условия конкретного
  feed остаются под контролем его владельца.

Публичные сайты и файловые зеркала нельзя гарантировать как «безлимитные»:
они могут менять условия, временно блокировать загрузки или становиться
недоступными. Цель этой архитектуры — убрать API-ключи, платные подписки,
персональные квоты и запросы к внешним lookup API на каждый объект, а не
обходить ограничения издателей.

## Удалённые интеграции

Из штатной архитектуры удалены:

- IPinfo и Shodan InternetDB;
- RIPEstat, RDAP и WHOIS;
- Team Cymru live WHOIS/DNS lookups;
- NVD per-CPE API;
- FIRST per-CVE API;
- CIRCL Vulnerability-Lookup и GitHub GHSA REST enrichment;
- Common Crawl и Wayback CDX;
- DNS-over-HTTPS cross-check;
- архивные/OSINT CLI-агрегаторы, которые подключают сторонние поисковые
  провайдеры с отдельными ключами и квотами.

Старые IPinfo/InternetDB/RDAP/RIPEstat названия не запускают сетевые запросы.
Они не должны появляться в новых конфигурациях источников.

## Диагностика

```bash
python starter.py --doctor
python starter.py --doctor --doctor-no-network
```

Doctor проверяет зависимости, SQLite и локальные NVD/EPSS/IPtoASN snapshots.
При сетевой диагностике публичные file feeds проверяются через те же дисковые
кеши и TTL, что и сканирование; crt.sh проверяется только по локальному CT cache,
без отдельного live-запроса. DNS-диагностика использует фиксированный пример
example.com. Doctor не сканирует цели и не вызывает AI.

## Запуск сканирования

```bash
python starter.py example.com --no-llm
python starter.py example.com --active --no-llm
```

Активные проверки запускайте только для целей, на тестирование которых у вас
есть разрешение. Scope enforcement пока не завершён; scope-метки не следует
считать механизмом авторизации.

Для package vulnerability matching добавляйте package assets с PURL:

```bash
python -m aegis seed "My Organization" package 'pkg:pypi/requests@2.31.0'
python -m aegis sbom import "My Organization" ./bom.json
python -m aegis scan "My Organization" --no-llm
```

Локальный каталог инструментов:

```bash
python -m aegis tools
python -m aegis tools --json
```

Ключевые ограничения и текущие несоответствия концепции остаются в
`IMPLEMENTATION_STATUS.md`; успешный одиночный запуск starter не означает,
что весь roadmap завершён.
