# AEGIS — Autonomous External Graph Intelligence System

AEGIS — локальная agentless EASM-система: пассивное обнаружение внешних активов, выбираемые оператором активные проверки, временной граф наблюдений, мониторинг изменений, объяснимые findings и локальный AI Analyst на Ollama.

Система работает со стороны оператора. На стороне организации не устанавливаются агенты, сенсоры или другое ПО. Данные и SQLite-хранилище остаются локальными; внешним службам отправляются только необходимые запросы к открытым источникам и разрешённым целям.

## Основные принципы

1. **Operator-controlled execution.** Активные проверки запускаются только при явном выборе режима оператором. Scope-метки сохраняются как инвентарные данные, но временно не участвуют в разрешении или запрете выполнения; полноценная авторизация будет добавлена отдельным этапом.
2. **Evidence-first.** Наблюдения хранят источник, время, confidence и ссылку/хэш доказательства. Повтор одинакового значения обновляет last_confirmed; новая запись появляется при изменении значения.
3. **Passive first.** CT, DNS, локальные IP→ASN/RIR/GeoIP/NVD/EPSS/OSV snapshots и открытые репутационные feeds дают первичную картину. Сетевые источники с пользовательскими квотами и per-object lookup API удаляются или заменяются локальными выгрузками. Активные проверки включаются отдельным режимом запуска; scope-метки пока не ограничивают сбор и анализ.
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

По умолчанию выполняются только пассивные коллекторы. Для активных проверок используйте `--active`. Все переданные цели обрабатываются одинаково; scope хранится как метаданные и пока не блокирует сбор.

### Активные проверки

    python starter.py 127.0.0.1 --active --no-llm

Флаг `--active` добавляет активные щупальца к запуску для всех указанных целей. Проверки владения, разрешений и scope enforcement отложены; метки scope носят только информационный характер. Используй активные режимы только для целей, на проверку которых у тебя есть разрешение.

В активных модулях есть сетевые проверки. Перед запуском учитывайте лимиты, интенсивность и ограничения сетевых проверок в concept.txt и roadmap.txt.

## Локальная конфигурация

- AEGIS_DATA — каталог БД и локальных данных (по умолчанию ./data).
- AEGIS_HOST / AEGIS_PORT — адрес и порт локального API (по умолчанию 127.0.0.1:8000).
- OLLAMA_URL — адрес локальной/домашней Ollama (по умолчанию http://127.0.0.1:11434).
- AEGIS_MODEL — модель Ollama (по умолчанию gpt-oss:20b).
- AEGIS_UA — честный User-Agent для HTTP-коллекторов.

Не помещайте API-ключи, приватные данные или содержимое секретов в Git. Настройки секретов должны передаваться через окружение.

## Certificate intelligence

AEGIS enriches selected CT logs with full X.509 leaf metadata and correlates
SAN domains/IPs into the temporal asset graph. The scoped --collect-intel bundle
combines DNS history, CT certificate ingestion, TLS leaf retrieval, system
trust-chain + hostname verification, certificate-expiry analysis, local
IP-to-ASN and GeoIP enrichment, and cached abuse.ch SSLBL fingerprint matches.
TLS handshakes are restricted to public DNS A/AAAA endpoints for names within
explicit root domains; out-of-root SAN names are recorded as graph-only
relationships. OCSP/CRL endpoints are catalogued but not queried automatically.

Run examples and evidence semantics are documented in RUN.md.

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
