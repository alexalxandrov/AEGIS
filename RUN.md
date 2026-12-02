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

Полный локальный backlog выбранных журналов будет добавлен в индекс.
CT-парсер сохраняет CN/SAN, SHA-256 и SHA-1 fingerprint для X.509 leaf,
issuer/subject, serial number, срок действия, алгоритмы подписи и открытого
ключа, OCSP/AIA/CRL URL-метаданные, индекс листа и оператора журнала.
Precertificate-записи сохраняются отдельно по хэшу TBS: fingerprint готового
сертификата для них не выдумывается.

Затем запустите комбинированный сбор:

~~~bash
python starter.py --collect-intel --cert-root example.com
~~~

Команда выполняет:
- DNS A/AAAA и историю DNS всех известных имён в пределах корневого домена;
- корреляцию CT-сертификатов с каждым SAN, включая связанные домены и IP SAN;
- разрешение публичных A/AAAA для имён из inventory и выбранного CT mirror;
- получение leaf-сертификата по SNI для каждого такого публичного IP на одном
  заданном TCP-порту (по умолчанию 443);
- независимую проверку цепочки доверия системным CA store и hostname;
- запись subject/issuer/serial, SHA-1/SHA-256, SAN, сроков действия, key size,
  signature algorithm, TLS version, cipher, OCSP и CRL URL-метаданных;
- добавление certificate/domain/IP/ASN узлов и временных рёбер в граф;
- локальное обогащение IPtoASN и DB-IP GeoIP, если их snapshots подготовлены;
- корреляцию SHA-1 fingerprints с TTL-кешируемым публичным abuse.ch SSLBL;
- сохранение изменений сертификатов и проверки доверия в локальную историю.

Для одного лишь CT enrichment без TLS handshakes:

~~~bash
python starter.py --cert-intel --cert-root example.com --cert-no-tls
~~~

Можно указать несколько --cert-root. Параметры: --cert-port, --cert-timeout,
--cert-delay-seconds и --cert-no-sslbl. TLS probing выполняется только для
имён, совпадающих с заданным root или являющихся его поддоменами, и только для
публичных адресов, реально возвращённых DNS. SAN-домены за пределами корня
добавляются в граф как связанные сущности, но автоматически не разрешаются и
не проверяются. Не запускаются перебор портов, brute-force имён или проверка
всего IP-пространства.

Проверка сертификата разделяет два факта: получение предъявленного leaf и
успешную валидацию системным хранилищем доверия. Просроченный, самоподписанный
или не совпадающий по hostname сертификат остаётся в инвентаре как evidence
с verified=false. SSLBL match — это точное совпадение SHA-1 отпечатка в
публичном threat-intelligence feed, а не автоматическое доказательство
компрометации конкретного сервера. OCSP/CRL/AIA URL сохраняются как метаданные,
но сами статусы отзыва не запрашиваются и не объявляются проверенными.

Основные таблицы: certificate_ct_inventory, certificate_current,
certificate_event, ct_certificate и ct_name. Текущие сертификаты и история
изменений доступны через /api/orgs/{org_id}/certificates,
/api/orgs/{org_id}/certificates/ct и
/api/orgs/{org_id}/certificates/events. Данные также связаны с asset
observations и temporal graph API.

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
/api/orgs/{org_id}/certificates и /api/orgs/{org_id}/certificates/events.

## Сканирование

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

Активные проверки запускайте только для целей, на тестирование которых у вас
есть разрешение. Scope enforcement пока не завершён; scope-метки не следует
считать механизмом авторизации.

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

## Диагностика

~~~bash
python starter.py --doctor
python starter.py --doctor --doctor-no-network
~~~

Doctor проверяет SQLite и готовность локальных NVD/EPSS/IPtoASN/RIR/GeoIP/OSV/CT
snapshots. Public feed health checks используют те же cache/TTL/backoff, что
и scan. CT check читает только локальный статус зеркала/crt.sh cache.

## Ограничения и документация

AI Analyst/Ollama, модели, prompts и AI calls в этой ветке не менялись.
Scope enforcement по-прежнему не завершён. Исторические статусы в
IMPLEMENTATION_STATUS.md не заменяют фактический тестовый прогон.
