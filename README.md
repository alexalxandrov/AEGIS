# AEGIS — Autonomous External Graph Intelligence System

AEGIS — локальная agentless EASM-система: пассивное обнаружение внешних активов, выбираемые оператором активные проверки, временной граф наблюдений, мониторинг изменений, объяснимые findings и локальный AI Analyst на Ollama.

Система работает со стороны оператора. На стороне организации не устанавливаются агенты, сенсоры или другое ПО. Данные и SQLite-хранилище остаются локальными; внешним службам отправляются только необходимые запросы к открытым источникам и разрешённым целям.

## Основные принципы

1. **Scope-first execution.** Активные сборщики разрешены только для активов с `VERIFIED` scope; проверка выполняется на уровне движка и runner непосредственно перед действием. Exclusions блокируют активную работу. Кандидаты и сторонние активы остаются доступны для пассивного обогащения.
2. **Evidence-first.** Наблюдения хранят источник, время, confidence и ссылку/хэш доказательства. Повтор одинакового значения обновляет last_confirmed; новая запись появляется при изменении значения.
3. **Passive first.** CT, DNS, локальные IP→ASN/RIR/GeoIP/NVD/EPSS/OSV snapshots и открытые репутационные feeds дают первичную картину. Сетевые источники с пользовательскими квотами и per-object lookup API удаляются или заменяются локальными выгрузками. Активные проверки включаются отдельно и дополнительно требуют `VERIFIED` scope.
4. **LLM is not the source of truth.** Ollama анализирует нормализованные данные и цитирует реальные asset/observation/finding IDs. LLM не создаёт факты и не запускает сетевые действия.
5. **Local-first, no Docker.** Python, SQLite, FastAPI, React/Vite и необязательная локальная Ollama. Для работы ядра не требуются Redis, облачная БД или платная подписка.

## Быстрый запуск

Требуется Python 3.10+.

    git clone https://github.com/alexalxandrov/AEGIS.git
    cd AEGIS
    python3 -m venv .venv
    source .venv/bin/activate
    python -m pip install -r requirements.txt
    python starter.py --sync-local-all-full
    python starter.py example.com --no-llm

На Windows PowerShell активируйте окружение командой .venv\Scripts\Activate.ps1.

Starter принимает несколько целей:

    python starter.py 127.0.0.1 1.1.1.1 8.8.8.8 --no-llm

CLI и API используют единый durable pipeline `jobs → runner`: запуск создаёт `scan_run`, отдельные `scan_task` и запись в очередь, а затем выполняет тот же профиль сборщиков, что и API. Обычная команда запускает полный local-first пассивный профиль по всему инвентарю организации, включая ранее найденные активы; переданные аргументы добавляются в инвентарь как seeds со статусом `CANDIDATE`, если они заранее не подтверждены.

Для активного профиля используйте `--active`. Он включает только выбранные HTTP/TLS и network-scan источники; runner повторно проверяет `VERIFIED` и exclusions непосредственно перед каждой активной операцией. DNS-адреса, обнаруженные у домена, по умолчанию остаются `THIRD_PARTY` и не становятся разрешёнными для активных проверок автоматически. Чтобы проверить IP активно, оператор должен отдельно подтвердить сам IP.

### Активные проверки

    python starter.py 127.0.0.1 --active --no-llm

Флаг `--active` выбирает активные щупальца, но не отменяет scope-контроль: движок запускает их только для активов, которые оператор явно отметил как `VERIFIED`. Статусы `CANDIDATE`, `THIRD_PARTY`, `OUT_OF_SCOPE` и активы из exclusions блокируют активные проверки. Само значение `VERIFIED` — операторская аттестация, а не автоматическое доказательство владения.

В активных модулях есть сетевые проверки. Перед запуском учитывайте лимиты, интенсивность и ограничения сетевых проверок в concept.txt и roadmap.txt.

## Локальная конфигурация

- AEGIS_DATA — каталог БД и локальных данных (по умолчанию ./data).
- AEGIS_HOST / AEGIS_PORT — адрес и порт локального API (по умолчанию 127.0.0.1:8000).
- OLLAMA_URL — адрес локальной/домашней Ollama (по умолчанию http://127.0.0.1:11434).
- AEGIS_MODEL — модель Ollama (по умолчанию lfm2.5:24b).
- AEGIS_UA — честный User-Agent для HTTP-коллекторов.

Не помещайте API-ключи, приватные данные или содержимое секретов в Git. Настройки секретов должны передаваться через окружение.

## Единый AI-агент на Ollama

`AI.py` и AI Analyst используют один runtime Ollama. При запуске агент ожидает доступности настроенной модели до 15 минут и прогревает её. Пассивный сбор `AI.py` выполняется через durable SQLite scheduler (`scan_run/scan_task`), а не прямыми вызовами сборщиков из LLM. `--interval` задаёт период AI-анализа; `--cadence-tier` задаёт cadence только для новых доменных/IP расписаний. Существующие расписания, включая отключённые, не перезаписываются. Scheduler supports passive domain/IP/certificate cadence and active cadence for VERIFIED domain, IP and service assets; service probes also require a VERIFIED parent IP.

~~~bash
python3 AI.py --help
python3 AI.py --target example.org --once
python3 AI.py --target example.org --cadence-tier high --interval 900
~~~

Цели должны быть явно переданы оператором либо заранее иметь `VERIFIED` scope в локальной базе. Для доменной или IP-цели агент создаёт passive schedule, если его ещё нет; `--cadence-tier` влияет только на новые расписания. Ранее отключённые расписания не включаются автоматически. Для IP используются PTR DNS, локальные ASN/RIR/GeoIP snapshots и public-feed correlation; active IP schedule через network_scan требует `VERIFIED`. Service/certificate schedules создаются через API после появления соответствующих asset records. Прямой passive tool из LLM отключён: сбор идёт через очередь. `--allow-active` добавляет отдельный активный инструмент, который всё равно требует `VERIFIED` scope и exclusions; он не меняет passive schedule.

Параметры Ollama остаются в существующих переменных `OLLAMA_URL` и `AEGIS_MODEL`; файл конфигурации и адрес подключения не изменяются скриптом агента. При удалённом Ollama endpoint агент только подключается к нему и не запускает там процессы.
All active HTTP metadata probes (including the legacy HTTP/TLS helpers) use HEAD-only requests. They do not read or persist page bodies, title text, favicon content, cookies or query strings; a 405 is recorded without GET fallback. Redirects are not followed automatically.

## Persistent per-asset monitoring

The API can persist a monitoring schedule for a domain, IP, service or certificate asset. Cadence tiers are `critical` (1 hour), `high` (6 hours) and `standard` (24 hours). Passive domain monitoring uses CT, DNS, email-policy metadata and SSLBL correlation. Passive IP monitoring uses PTR DNS, local IP-to-ASN/RIR/GeoIP snapshots and locally matched public reputation feeds. Certificate assets are created from stored TLS fingerprints and use local expiry evaluation plus passive SSLBL correlation.

~~~http
POST /api/assets/{asset_id}/monitoring-schedule
Content-Type: application/json

{"cadence_tier":"high","mode":"passive"}
~~~

For a VERIFIED service asset whose parent IP is also VERIFIED, use `{"cadence_tier":"standard","mode":"active"}`; its canonical value must be `tcp://parent-ip:port`. For a `certificate_sha1` asset, use `{"cadence_tier":"standard","mode":"passive"}`; active certificate schedules are rejected.\n\nList schedules with `GET /api/orgs/{org_id}/monitoring-schedules`; remove one with `DELETE /api/assets/{asset_id}/monitoring-schedule`. Each due schedule creates a durable, asset-scoped `scan_run` and queue task in SQLite. The API process dispatches due jobs; overdue schedules are picked up after API restart. This durable per-asset scheduler is the canonical scheduled-scan path. `AI.py` bootstraps missing passive schedules for explicit domain/IP targets and uses the same dispatcher and queue; its `--interval` controls AI analysis cadence, not scan cadence. Existing schedules are preserved.

Active monitoring is explicit opt-in (`mode: "active"`) and can only be scheduled for an asset already marked `VERIFIED`. Domain checks add HTTP/TLS metadata and the metadata-only HEAD crawler; IP checks use the existing network_scan collector. Service assets are discovered as `CANDIDATE` children of an IP and require separate `VERIFIED` approval; service schedules also require the parent IP to remain `VERIFIED` and perform one TCP connect to the exact IP:port without sending application data. Certificate schedules are passive only. The runner rechecks scope and exclusions immediately before active probes. Optional Telegram/e-mail/HTTPS-webhook alerts and scheduled digests use a durable SQLite outbox; delivery is disabled until an operator configures the corresponding environment variables. See RUN.md.

## Certificate intelligence

AEGIS enriches selected CT logs with X.509 metadata and correlates SAN domains
and IPs into the temporal graph. The scoped --collect-intel bundle combines
DNS history, CT ingestion, TLS leaf retrieval, system trust-chain and hostname
verification, expiry analysis, reverse DNS, local ASN/GeoIP enrichment and
abuse.ch SSLBL SHA-1 correlation. TLS handshakes are restricted to public DNS
A/AAAA endpoints for names inside explicit root domains; out-of-root SAN names
are graph-only. OCSP/CRL URLs are catalogued but not queried automatically.

See RUN.md for commands, scope behavior and evidence semantics.

## Собственная история DNS и BGP

Помимо snapshot-источников AEGIS умеет накапливать временную историю DNS и маршрутизации:

- `--sync-dns-history` опрашивает A/AAAA/CNAME/NS/MX/TXT/SOA/CAA/SRV/DS/DNSKEY для заданного корневого домена, известных доменов из инвентаря и выбранного локального CT mirror. Сохраняются добавления/удаления записей, TTL, resolver и время; произвольного лимита на число имён или событий нет.
- `--sync-bgp-ris` индексирует официальные RIPE RIS MRT update/RIB archives локальным BGPKIT parser. Фильтр обязательно задаётся через `--bgp-prefix`; история хранит BGP announcements/withdrawals, peer, AS path, origin ASN и URL архива. Синхронизация возобновляется по уже обработанным файлам; размер batch не обрезает общий набор.

Для BGP-парсера установите дополнительную зависимость: `python -m pip install -r requirements-bgp.txt`.

Примеры и ограничения приведены в [RUN.md](RUN.md). Эти сборщики используют открытые архивы/обычные DNS-запросы и не обходят ограничения или правила операторов источников.

## Архитектура

- aegis/db.py — SQLite schema, миграции, observations, очередь.
- aegis/scope.py — состояния scope, exclusions и журнал активных решений.
- aegis/engine.py — реестр и исполнитель планов щупалец.
- aegis/runner.py / aegis/jobs.py — сбор источников, scan runs и фоновые задачи.
- aegis/tentacles/local_vuln_db.py — локальные снимки NVD 2.0 и FIRST EPSS.
- aegis/tentacles/local_ip_asn.py — локальная IPv4/IPv6 IPtoASN база.
- aegis/tentacles/rir_stats.py — локальный индекс делегирования IPv4/IPv6/ASN по данным NRO/RIR.
- aegis/tentacles/local_geoip.py — локальная DB-IP City Lite geolocation база (CC BY 4.0, обязательная атрибуция).
- aegis/tentacles/local_osv_db.py — полная локальная OSV база по экосистемам и пакетам.
- aegis/tentacles/ct_mirror.py — возобновляемое зеркало выбранных Certificate Transparency logs.
- aegis/store.py, aegis/graph.py, aegis/diff.py — граф, история, изменения.
- aegis/ai_analyst.py, aegis/digest.py — локальный аналитик и цитируемые дайджесты.
- aegis/risk_engine.py — explainable risk scoring.
- aegis/api/ — локальный FastAPI backend; web/ сохранён в репозитории, но разработка UI/сайта отложена.

## Проверки

    python -m pytest
    npm --prefix web install
    npm --prefix web run build

Сейчас проект находится в активной фазе восстановления: IMPLEMENTATION_STATUS.md содержит проверенные несоответствия текущего кода концепции и последовательность исправлений. Не считайте отдельный успешный запуск starter подтверждением завершённости roadmap.

## Документы проекта

- concept.txt — архитектура, границы безопасности и продуктовые требования.
- first_idea.txt — пользовательские сценарии и продуктовое видение.
- competitors_analyse.txt — позиционирование и конкуренты.
- roadmap.txt — фазы, критерии готовности и контрольные точки.
- IMPLEMENTATION_STATUS.md — фактическое состояние реализации.
