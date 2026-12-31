# Запуск AEGIS

AEGIS работает локально, без Docker. Нужны Python 3.10+ и зависимости из
requirements.txt.

## Первый запуск

~~~bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt

python starter.py --doctor
python starter.py --sync-local-asn
python starter.py --sync-local-rir
python starter.py --sync-local-geoip
python starter.py --sync-local-osv
python starter.py --sync-local-intel-full
python starter.py example.com --no-llm
~~~

Для Windows PowerShell используйте .venv\Scripts\Activate.ps1.

Эти команды создают отдельные локальные SQLite snapshots. Полные базы могут
занимать заметное место на диске, особенно OSV и CT mirror. Сначала проверьте
свободное пространство и запускайте синхронизацию отдельно от сканирования.

## Локальные базы

| Данные | Исходная выгрузка | Локальная обработка |
|---|---|---|
| NVD CVE/CVSS/CPE | NVD 2.0 yearly/recent/modified bulk feeds | SQLite; offline CPE applicability |
| EPSS | Полный ежедневный CSV FIRST | SQLite; локальные score/percentile |
| IP → ASN | IPtoASN combined IPv4+IPv6 TSV.GZ | SQLite range index |
| RIR allocation | NRO consolidated delegated-extended records | SQLite; реестр, страна, тип ресурса и дата allocation |
| IP geolocation | Monthly DB-IP City Lite CSV.GZ | SQLite range index; country, region, city, approximate coordinates; CC BY 4.0 attribution required |
| OSV package advisories | Полный all.zip по всем экосистемам | SQLite; локальное PURL/package/version matching |
| CT certificates | Выбранные RFC6962 CT logs | SQLite; SAN/CN names, certificate entries, per-log cursor |
| IP reputation | IPsum, CINS Army, Feodo, Spamhaus, FireHOL, Blocklist.de, DShield, Tor Exit, Emerging Threats и ThreatHive | Дисковый cache; CIDR/IP correlation локально |
| TLS certificate blacklist | abuse.ch SSLBL CSV | Дисковый cache; локальная сверка fingerprints |

## Синхронизация локальных snapshots

Первичное заполнение (полная история NVD плюс остальные локальные базы):

~~~bash
python starter.py --sync-local-all-full
~~~

Повторные/ежедневные обновления всех локальных bulk snapshots:

~~~bash
python starter.py --sync-local-all
~~~

- IPtoASN и NRO/RIR — bulk-выгрузки с локальным ETag/SHA-256 сравнением.
- `--sync-local-all-full` последовательно обновляет все локальные базы и загружает полную NVD yearly history. `--sync-local-all` выполняет ту же последовательность, но использует NVD recent/modified delta feeds. Ошибка одного источника отражается в `errors`, но не останавливает обновление остальных.
- DB-IP City Lite — текущая месячная выгрузка; если текущий релиз ещё не опубликован, sync проверяет предыдущий месяц. Для отображения/использования результатов сохраняйте атрибуцию “IP Geolocation by DB-IP” и ссылку https://db-ip.com.
- OSV — полная multi-ecosystem ZIP база. Если издатель предоставляет ETag,
  синхронизация проверяет его HEAD-запросом и пропускает неизменившийся архив;
  если ETag отсутствует, скачивает архив и сверяет SHA-256.
- NVD — .meta sidecar recent/modified/year feeds, чтобы не скачивать
  неизменившиеся файлы; FIRST EPSS обновляется полным ежедневным CSV.
- Неудачный импорт не должен удалять предыдущую зафиксированную SQLite-базу.

## Собственное зеркало Certificate Transparency

AEGIS может индексировать сами CT-журналы, а не зависеть только от crt.sh.

Список журналов и их статусы:

~~~bash
python starter.py --refresh-ct-log-list
python starter.py --list-ct-logs
~~~

Выберите конкретный LOG_NAME из списка, например:

~~~bash
python starter.py --sync-ct-log LOG_NAME
~~~

Для продолжительного сбора:

~~~bash
python starter.py --sync-ct-log LOG_NAME --ct-max-entries-per-run 10000 --ct-batch-size 128 --ct-delay-seconds 1
~~~

Для регулярного обновления всех ранее выбранных журналов используйте:
~~~bash
python starter.py --sync-ct-selected --ct-max-entries-per-run 10000
~~~
Команда проходит по журналам, ранее выбранным через --sync-ct-log, и продолжает
каждый с собственного сохранённого курсора.

Для одного полного прохода по всему опубликованному backlog (без ограничения
числа записей на один запуск) используйте `--ct-max-entries-per-run 0`.
Размер HTTP-пакета и минимум 1 секунда между запросами сохраняются: это не
потолок истории, а ограничение нагрузки на CT-оператор.

Запускайте ту же команду повторно: индекс сохраняет next_index для каждого
журнала и продолжает с последней реально полученной записи. 10000 ограничивает
один запуск, а не общую историю. Если журнал возвращает меньше записей, чем
запрошено, курсор сдвигается только на фактический размер ответа. При 429/503
AEGIS применяет backoff и сохраняет причину ошибки.

Когда все выбранные журналы догнаны до текущего reported tree size, доменные
имена ищутся в локальном CT mirror и отдельный запрос к crt.sh не нужен.
Пока выбранные журналы догоняют историю, collector объединяет локальный индекс
с ранее сохранённым локальным crt.sh cache; новые сетевые запросы к crt.sh отключены.
Полнота mirror относится только к выбранным журналам, а не ко
всему мировому CT ecosystem. Не выбирайте все журналы без оценки размера,
скорости и условий их операторов.

## История DNS (локальная, append-only)

Укажите корневые домены, которые вы вправе исследовать:

~~~bash
python starter.py --sync-dns-history --dns-root example.com
~~~

Можно передать несколько корней. При отсутствии `--dns-root` используются
позиционные аргументы. По умолчанию коллектор добавляет имена из локального
инвентаря и выбранного CT mirror, но запрашивает только сам корень и его
субдомены. Используются DNS A/AAAA/CNAME/NS/MX/TXT/SOA/CAA/SRV/DS/DNSKEY и
отдельная TXT-проверка `_dmarc`. Изменения записываются в основную SQLite БД
в таблицы `dns_history_event`, `dns_history_current` и связываются с
временным графом. Одинаковые повторные ответы не создают лишние события;
таймауты не трактуются как удаление записи.

Для постепенного накопления запускайте команду повторно из cron/systemd.
`--dns-delay-seconds` задаёт pacing между запросами, а не максимальное число
имён. Не отключайте pacing при большом инвентаре и соблюдайте политику
используемого DNS-resolver.

## История BGP из RIPE RIS MRT

Требуется дополнительная зависимость `pybgpkit-parser` из отдельного optional-файла:

~~~bash
python -m pip install -r requirements-bgp.txt
~~~

Вначале задайте точные префиксы и небольшой временной
отрезок:

~~~bash
python starter.py --sync-bgp-ris \
  --bgp-prefix 203.0.113.0/24 \
  --bgp-rrc rrc00 \
  --bgp-kind both \
  --bgp-since 2026-12-01T00:00:00Z \
  --bgp-until 2026-12-01T08:00:00Z
~~~

`updates` содержит 5-минутные BGP UPDATE архивы; `ribs` — snapshots каждые
8 часов; `both` нужен для snapshot baseline плюс последующих изменений.
По умолчанию обрабатывается последний завершённый час update-архивов и один
collector `rrc00`. Архивы хранятся в `AEGIS_DATA/bgp_mrt`, индекс и история —
в `bgp_ris.sqlite3`. Обработанные URL пропускаются; незавершённые/ошибочные
архивы можно повторить. Уменьшение `--bgp-batch-size` не уменьшает итоговую
выборку: пакет — только транзакционный блок. Для охвата нескольких коллекторов
повторите `--bgp-rrc`; учитывайте размер MRT архивов и свободное место.

BGP фильтруется по заданным IP/CIDR и не выполняет сканирование хостов.
После импорта matching IP-активы локального инвентаря связываются с
наблюдаемым origin ASN. Route announcements и withdrawals сохраняются
отдельно, включая peer и исходный архив. Публикация файлов происходит по
расписанию RIPE RIS; отсутствующий/ещё не опубликованный архив отражается как
ошибка, а не скачивается через альтернативный обходной endpoint.

## Комплексная DNS/CT/TLS-разведка и корреляция

Перед использованием убедитесь, что корневые домены принадлежат вам или
явно разрешены для проверки. Сначала обновите список CT-журналов и выберите
журналы по именам, показанным в списке:

~~~bash
python starter.py --refresh-ct-log-list
python starter.py --list-ct-logs
python starter.py --sync-ct-log LOG_NAME --ct-max-entries-per-run 0
~~~

CT mirror сохраняет CN/SAN, SHA-256/SHA-1 fingerprint для X.509 leaf,
subject/issuer, serial number, срок действия, алгоритм подписи и тип/размер
публичного ключа, OCSP/AIA/CRL URL-метаданные, индекс leaf и оператора журнала.
Precertificate-записи хранятся отдельно по TBS-хэшу: fingerprint готового
сертификата для них не выдумывается. Полнота относится только к выбранным
журналам CT, а не ко всему мировому CT ecosystem.

Запустите комбинированный сбор:

~~~bash
python starter.py --collect-intel --cert-root example.com
~~~

Команда объединяет DNS A/AAAA/CNAME/NS/MX/TXT/SOA/CAA/SRV/DS/DNSKEY/DMARC
history, CT-сертификаты, SAN-домены и IP, DNS-адреса для имён внутри корня,
TLS leaf metadata, проверку hostname и системной CA-цепочки, reverse-DNS PTR,
локальные ASN/GeoIP snapshots и сопоставление сертификатов с abuse.ch SSLBL.
Смена сертификата, срока действия или состояния проверки сохраняется в
append-only certificate_event.

Только пассивная CT-инвентаризация без TLS:

~~~bash
python starter.py --cert-intel --cert-root example.com --cert-no-tls
~~~

Можно указать несколько --cert-root. Параметры: --cert-port,
--cert-timeout, --cert-delay-seconds, --cert-no-sslbl, --cert-no-ptr.
TLS probing ограничено одним портом и публичными A/AAAA адресами доменов,
совпадающих с корнем или являющихся его поддоменами. Все SAN-связи, включая
внешние домены/IP, записываются в граф, но внешние SAN не разрешаются и не
проверяются автоматически. Не выполняются перебор портов, DNS brute-force
или проверка всего IP-пространства.

Проверка сертификата разделяет получение предъявленного leaf и успешную
валидацию системным trust store + hostname. Недоверенный, самоподписанный,
просроченный или несовпадающий сертификат остаётся в инвентаре как evidence
с verified=false. OCSP/CRL/AIA URL сохраняются как метаданные; сами статусы
отзыва автоматически не проверяются. SSLBL match также является индикатором
для анализа, а не доказательством компрометации текущего endpoint.

Основные таблицы: certificate_ct_inventory, certificate_current,
certificate_event, ct_certificate, ct_name. Данные также доступны через
asset observations, temporal graph и paginated certificate API:
/api/orgs/{org_id}/certificates, /api/orgs/{org_id}/certificates/ct и
/api/orgs/{org_id}/certificates/events.

### Политика crawler

Crawler запускается только при явном выборе источника и после проверки `VERIFIED` scope. Он работает в режиме `HEAD-only`: URL обнаруживаются через same-origin sitemap, затем фиксируются HTTP status и ограниченный набор заголовков. HTML/body ресурсов, cookies, формы, авторизационные данные и query-параметры не скачиваются и не сохраняются. Если HEAD не поддерживается (например, 405), это записывается как результат; fallback на GET не выполняется. Redirect за пределы исходного origin не следует.

Активные HTTP/TLS metadata-пробы используют только `HEAD`. HTML/body, title, favicon, cookies и query-параметры не читаются и не сохраняются; `405` фиксируется без fallback на `GET`, redirect автоматически не проходится. Проверка CNAME destination в Subtakeover допускается только когда конечный домен отдельно присутствует в inventory, имеет `VERIFIED` и не исключён.

## Постоянный мониторинг отдельных доменов

API поддерживает SQLite-backed расписание для доменного актива. Cadence tiers:

| Tier | Интервал |
|---|---:|
| `critical` | 1 час |
| `high` | 6 часов |
| `standard` | 24 часа |

Создать или обновить пассивное расписание:

~~~http
POST /api/assets/{asset_id}/monitoring-schedule
Content-Type: application/json

{"cadence_tier":"high","mode":"passive"}
~~~

Просмотреть расписания организации: `GET /api/orgs/{org_id}/monitoring-schedules`. Удалить: `DELETE /api/assets/{asset_id}/monitoring-schedule`.

Passive domain profile выполняет CT, DNS и email-policy сбор по выбранному домену. Passive IP profile выполняет PTR DNS, локальное IP-to-ASN/RIR/GeoIP обогащение и локальное сопоставление public reputation feeds по одному выбранному IP. При asset-scoped run reverse-DNS PTR enrichment ограничен IP-адресами, явно выбранными или связанными с выбранным доменом через `resolves_to`; он не обходит весь IP inventory. Scheduler создаёт durable `scan_run`/queue job и сохраняет `next_run_at` в SQLite. API process dispatches due schedules; после перезапуска просроченные расписания подхватываются снова. `AI.py` теперь создаёт отсутствующие passive schedules для доменных и IP-целей и запускает тот же dispatcher/queue; прямой passive tool из LLM отключён. Существующие расписания и их enabled state не перезаписываются. `--interval` задаёт период AI-анализа, `--cadence-tier` — cadence только для новых domain/IP расписаний.

Active profile включается только явно через `{"cadence_tier":"critical","mode":"active"}` и доступен при текущем `VERIFIED` scope. Он добавляет HTTP/TLS metadata и metadata-only HEAD crawler. Scope и exclusions повторно проверяются непосредственно перед активными запросами; если scope позже изменён, active часть будет заблокирована. Passive cadence поддерживает domain/IP; active cadence поддерживает domain и VERIFIED IP assets через network_scan. Service/certificate cadence пока не реализованы. Уведомления и scheduled digest доступны через opt-in outbox, см. раздел Alerts.

## Сканирование

`starter.py` и API используют один execution path: `jobs.create_run()` создаёт устойчивую запись сканирования, а `jobs.execute_run()` вызывает `runner.run_org()`, рассчитывает diff и сохраняет findings/change events. CLI исполняет job синхронно в foreground; API использует тот же job worker в фоне.

Обычный `python starter.py example.com --no-llm` добавляет seed и запускает полный local-first пассивный профиль по всему инвентарю выбранной организации, а не только по переданным аргументам. Выбор источников централизован в `aegis.jobs.default_sources()`.

`--active` переключает профиль на active и добавляет HTTP/TLS и network-scan. Это не подтверждает scope: каждый домен и IP проверяются runner непосредственно перед активной операцией. Обнаруженные DNS IP остаются `THIRD_PARTY`, пока оператор отдельно не подтвердит их как `VERIFIED`; exclusions всегда имеют приоритет.


~~~bash
python starter.py example.com --no-llm
python starter.py example.com --active --no-llm
~~~

Пассивный scan использует локальные NVD/EPSS/OSV/IP-ASN/RIR/GeoIP базы, локальные
public-feed snapshots и CT mirror, если он выбран и догнан. Обычный scan не
делает запрос к OSV/NVD/ASN lookup API для каждого отдельного объекта.
 Пассивное обогащение обрабатывает весь сохранённый inventory без общего
лимита 300 активов/IP. Параметр limit оставлен для per-run budget выбранных
active network probes; это не ограничивает локальные snapshot lookups.

Активные проверки доступны только для активов со статусом `VERIFIED`. Проверка
выполняется в engine и runner непосредственно перед активным действием.
`CANDIDATE`, `THIRD_PARTY`, `OUT_OF_SCOPE` и assets, совпавшие с exclusions,
блокируются. Перевод в `VERIFIED` — явная операторская аттестация через API/UI;
само добавление seed или обнаружение актива не даёт такого разрешения.
Пассивное обогащение может продолжаться для кандидатных и сторонних активов.

Для package vulnerability matching добавляйте package assets с PURL:

~~~bash
python -m aegis seed "My Organization" package 'pkg:pypi/requests@2.31.0'
python -m aegis sbom import "My Organization" ./bom.json
python -m aegis scan "My Organization" --no-llm
~~~

## Что остаётся внешним

- DNS и выбранные active probes используют обычные публичные сетевые протоколы.
- Previously cached crt.sh rows are read locally only while the selected CT mirror
  is incomplete. New per-domain crt.sh requests and automatic refreshes are disabled.
- Файловые feed publishers могут менять TTL, лицензии, URLs и доступность.
- Синхронизация NVD, EPSS, OSV, IPtoASN, RIR, DB-IP GeoIP и CT использует официальные
  выгрузки и публичные endpoint. Это не даёт права игнорировать ограничения,
  fair-use policy или права издателя.

«Без лимитов» здесь означает отсутствие платных API keys, персональных квот и
искусственного общего потолка на число импортируемых записей. Это не означает
бесконечный диск/память или право обходить сетевые ограничения источников.
Защитные ceilings на размер одного файла/записи предотвращают повреждение
локальной системы; они не должны обрезать валидный dataset молча.

## Alerts и scheduled digests

Доставка отключена по умолчанию. Каналы включаются только переменными окружения; токены и SMTP-пароли не записываются в SQLite или Git. Можно включить несколько каналов одновременно.

~~~bash
# Telegram
AEGIS_TELEGRAM_BOT_TOKEN=...
AEGIS_TELEGRAM_CHAT_ID=...

# HTTPS webhook
AEGIS_WEBHOOK_URL=https://hooks.example.net/aegis

# SMTP (порт 465 — implicit TLS; остальные порты используют STARTTLS)
AEGIS_SMTP_HOST=mail.example.net
AEGIS_SMTP_PORT=587
AEGIS_SMTP_FROM=aegis@example.net
AEGIS_SMTP_TO=ops@example.net
AEGIS_SMTP_USER=...
AEGIS_SMTP_PASSWORD=...

# Периодический digest; 0/не задано — отключён; допустимый диапазон 1..8760 ч.
AEGIS_DIGEST_INTERVAL_HOURS=24
~~~

После scan AEGIS ставит alert в SQLite outbox, если появились новые findings или изменения. API/AI scheduler доставляет сообщения; foreground CLI также отправляет накопившиеся alerts после завершения scan. Доставка повторяет временные ошибки с exponential backoff; после исчерпания попыток запись получает статус failed. Scheduled digest формируется детерминированно без LLM и отправляется по включённым каналам. Первый запуск только создаёт расписание; первая отправка происходит после заданного интервала. Webhook принимает только HTTPS URL. Доставка имеет семантику at-least-once: авария после приёма сообщения внешним каналом, но до отметки sent, может привести к повторной отправке.

Проверить очередь и попытки доставки можно в таблице `notification_outbox`; значения секретов в ней отсутствуют.

## Диагностика

~~~bash
python starter.py --doctor
python starter.py --doctor --doctor-no-network
~~~

Doctor проверяет SQLite и готовность локальных NVD/EPSS/IPtoASN/RIR/GeoIP/OSV/CT
snapshots. Public feed health checks используют те же cache/TTL/backoff, что
и scan. CT check читает только локальный статус зеркала/crt.sh cache.

## Ограничения и документация

## Единый AI-агент Ollama

`AI.py` запускает объединённый runtime AEGIS/Ollama. Он ожидает настроенную
модель до 15 минут и выполняет прогрев. Пассивные задания создаются и выполняются
через durable SQLite scheduler и общую очередь AEGIS; прямой passive collection
tool из LLM отключён. `--interval` управляет периодом AI-анализа, а `--cadence-tier`
задаёт частоту только для новых domain/IP расписаний. Passive cadence поддерживает
domain/IP; active IP cadence требует VERIFIED scope и использует network_scan; service и certificate cadence пока не реализованы. Модель получает только
фиксированные инструменты AEGIS; произвольные shell, Python, SQL и файловые
операции ей не предоставляются.

~~~bash
# Проверить параметры запуска
python3 AI.py --help

# Один проход диспетчеризации и один цикл AI-анализа
python3 AI.py --target AUTHORIZED_DOMAIN --once

# Постоянный AI-анализ каждые 15 минут; collection cadence — из расписания
python3 AI.py --target AUTHORIZED_DOMAIN --cadence-tier high --interval 900

# Активные инструменты — только при явном флаге и VERIFIED scope
python3 AI.py --target AUTHORIZED_DOMAIN --allow-active
~~~

Замените `AUTHORIZED_DOMAIN` на домен, который вы вправе исследовать.
Без `--target` агент берёт только уже VERIFIED цели из локального инвентаря.
`--allow-active` не обходит проверку scope: активный сборщик всё равно
потребует VERIFIED и не будет работать по excluded активу.

Параметры подключения не перезаписываются агентом: используйте настроенные
`OLLAMA_URL` и `AEGIS_MODEL`. Если Ollama находится на отдельном Linux-хосте,
агент только обращается к API указанного endpoint и не пытается запускать
процессы на удалённой машине.

## Local diagnostics and database recovery

The read-only doctor is offline by default. It checks Python/runtime dependencies, data-directory writability, SQLite integrity and foreign keys, schema version, core tables, queue age/leases, and local backup inventory. It does not apply migrations or make network requests unless explicitly requested.

~~~bash
# Offline, read-only local checks
python -m aegis doctor
python -m aegis doctor --json

# Optional external source and local Ollama checks
python -m aegis doctor --network --ollama

# Create a verified consistent SQLite backup at a new path
python -m aegis backup --output ./backups/aegis-$(date +%F-%H%M%S).sqlite3

# Restore to a new, non-existing path; the source backup is not changed
python -m aegis restore ./backups/aegis-backup.sqlite3 --to ./data/aegis-restored.sqlite3
~~~

Backup/restore uses SQLite's online backup API and verifies `integrity_check` and `foreign_key_check`. Restore never overwrites an existing destination. A successful restore to a separate path is a recovery artifact, not an instruction to replace the live database; review it and perform any operational switch separately with a backup and rollback plan.


## API binding and remote access safety

The default API bind is loopback-only. AEGIS does not implement user authentication. The standard CLI refuses non-loopback binds unless the operator explicitly opts in:

~~~bash
# Default safe local bind
python -m aegis serve

# Remote bind: only behind a trusted private VPN/tunnel, host firewall
# and an external authentication boundary. Never expose directly to Internet.
python -m aegis serve --host 0.0.0.0 --allow-remote-bind
~~~

The explicit flag is not authentication or encryption. It only confirms that the operator acknowledges the remote exposure. The doctor command reports a warning whenever the configured host is not loopback.
