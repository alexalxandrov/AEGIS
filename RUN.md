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
