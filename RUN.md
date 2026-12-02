# Запуск (без Docker; Python 3.10+ и зависимости из requirements.txt)
    python -m aegis init
    python -m aegis check
    python -m aegis org MyOrg
    python -m aegis seed MyOrg domain example.com            # CANDIDATE
    python -m aegis probe 1                                   # должно быть ОТКЛОНЕНО
    python -m aegis seed MyOrg domain mydomain.com --verified # только своё!
    python -m unittest discover tests
Ollama (опционально): установить нативно с ollama.com, `ollama pull llama3.2:3b`.

## Регулярный запуск (без docker)
Один раз: `python -m aegis scan MyOrg` (run + web + diff + дайджест).
По расписанию, вариант 1 (cron, каждые 6 ч): `crontab -e` и строка
`0 */6 * * * cd ~/AI/AEGIS-main/AEGIS-main && python -m aegis scan MyOrg --no-llm >> data/cron.log 2>&1`
Вариант 2 (в терминале/tmux): `python -m aegis watch MyOrg --every 6`

## Диагностика среды

Перед первым запуском можно выполнить полный self-check:

```bash
python starter.py --doctor
```

Проверяются Python-зависимости, optional CLI-инструменты, DNS/TLS, каталог данных,
SQLite integrity/schema/foreign keys и доступность публичных источников по фиксированным
тестовым URL. Команда не запускает сканирование целей и не вызывает AI/LLM.
Для полностью офлайн-проверки: `python starter.py --doctor --doctor-no-network`.

## Разведывательные источники без API-ключей

- CT / crt.sh, DNS (системные или `AEGIS_DNS_RESOLVERS`), RDAP, RIPEstat, Wayback CDX.
- Shodan InternetDB — публичные IP metadata, порты, CPE и CVE hints.
- IPinfo Legacy Public API — hostname, ASN/организация и страна без регистрации или токена; общий anonymous cap — 1 000 запросов/сутки на egress IP, поэтому AEGIS ограничивает до 20 новых IP за scan и кэширует ответ на 7 дней. IPinfo Lite — отдельный бесплатный продукт, который уже требует токен; он не используется.
- Team Cymru IP-to-ASN — бесплатный community WHOIS/DNS mapping без аккаунта/API-ключа; отдаёт origin ASN, BGP prefix, RIR, allocation date и AS name. AEGIS группирует до 250 IP за bulk-запросы отдельно по IPv4/IPv6 и кэширует четыре часа. Это маршрутизационные метаданные, не GeoIP.
- Team Cymru IP-to-ASN — бесплатный community WHOIS/DNS mapping без аккаунта/API-ключа; отдаёт origin ASN, BGP prefix, RIR, allocation date и AS name. AEGIS группирует до 250 IP за bulk-запросы отдельно по IPv4/IPv6 и кэширует четыре часа. Это маршрутизационные метаданные, не GeoIP.
- abuse.ch SSLBL certificate blacklist — публичный CSV SHA‑1 fingerprints TLS-сертификатов, без токена/аккаунта; feed обновляется каждые 5 минут, AEGIS использует кэш 10 минут. Сопоставление запускается только по сертификатам из уже сохранённых `http_tls` наблюдений. Старый SSLBL IP blacklist deprecated с 3 января 2025 года и не используется.
- NVD CVE API 2.0 — CPE applicability enrichment; ключ необязателен.
- CISA KEV + CISA alerts RSS + публичный каталог NSA — без API-ключей.
- CIA FOIA Reading Room — только публичные declassified-документы, отдельная историческая коллекция, не live cyber threat feed.
- CIRCL Vulnerability-Lookup — открытый CVE/advisory JSON API без регистрации и API-ключей; вместе с ним CVE enrichment обращается к FIRST EPSS и GitHub GHSA.
- FIRST EPSS — ежедневная вероятность эксплуатации CVE и percentile; API без регистрации, с атрибуцией FIRST.
- Feodo Tracker — публичный JSON-фид C2 IP; Spamhaus DROP — CIDR; ThreatHive — IP blocklist CC BY 4.0. AEGIS сопоставляет их с IP инвентаря локально и не обращается к адресам из списков.
- IPsum — открытый IP-список, ежедневно агрегирующий 30+ публичных источников; поле `source_count` показывает, в скольких списках совпал адрес. Это счётчик пересечений, а не вероятность, severity или подтверждённый инцидент. Лицензия Unlicense, кэш 24 часа.
- CINS Army — отдельный открытый текстовый список до 15 000 IP-адресов, который издатель разрешает скачивать и обрабатывать. Это не полный сервис CINS Active Threat Intelligence/Sentinel, который доступен клиентам Sentinel. Кэш AEGIS — 24 часа; у публичного списка нет поля времени/причины включения IP.\n- Blocklist.de — открытый экспорт общего списка и отдельных SSH/Apache/Mail IP-списков за последние 48 часов; списки генерируются каждые 30 минут. SANS DShield — Top IP feed и Top 20 атакующих /24 подсетей за три дня; обновлять не чаще раза в час. Оба источника не требуют ключа/аккаунта, но требуют атрибуции/соблюдения условий (DShield запрещает перепродажу данных). DShield /24 — контекст сетевого диапазона, не доказательство злонамеренности каждого адреса внутри него.
- FireHOL Level 1 — агрегированный публичный netset; возможны ложные срабатывания, права и условия отдельных upstream-списков различаются.
- Emerging Threats Block IPs — публичный агрегированный IP/CIDR-фид без аккаунта и API-ключа; имеет пересечения с DShield, Spamhaus и abuse.ch, поэтому не считай совпадения независимыми доказательствами.
- Tor Exit Relays — актуальный публичный TorDNSEL список exit IP без регистрации; используется только как контекст анонимизационной сети, не как репутация/признак вредоносности.
- Common Crawl — публичный CDX-индекс архивных URL, без аккаунта/API-ключа; недельный кэш и задержка между запросами. Архивные URL сохраняются как evidence и не загружаются автоматически.
- DNS-over-HTTPS — параллельная проверка A/AAAA через Cloudflare, Google Public DNS и Quad9 (RFC 8484 wire-format), фиксация расхождений по каждому резолверу и DNSSEC AD; без аккаунтов/API-ключей, кэш 12 часов.
- GitHub Security Advisory Database — поиск публичных GHSA/CVE и затронутых версий пакетов без токена; AEGIS ограничивает до пяти CVE-запросов за скан, GitHub ограничивает анонимный REST API 60 запросами/час на IP.
- OSV.dev — пакетная проверка зависимостей по PURL `pkg:ecosystem/name@version`; до 100 пакетов в одном querybatch, без ключей и аккаунта. Этот адаптер включится, когда в inventory появятся `package` assets; доменные/IP seed автоматически не превращаются в пакеты.
- WHOIS — регистрационные метаданные без сохранения registrant/contact PII.
- Amass и Subfinder — optional локальные бинарники в passive режиме; для отдельных провайдеров могут быть необязательные ключи.
- Assetfinder — отдельный opt-in passive subdomain enumerator: запускает только `assetfinder --subs-only` для доменов seed и фильтрует результаты до корневого домена и его поддоменов. Сам бинарник не требует аккаунта, но его дополнительные встроенные провайдеры Facebook, VirusTotal и Spyse требуют собственные credentials; базовые CT/Wayback-провайдеры остаются отдельными. В AEGIS источники этих провайдеров ограничены их собственными условиями и могут быть недоступны без ключей.
- Локальный каталог обнаруживает 43 инструмента: Nmap, Naabu, Masscan, RustScan, Nuclei, httpx, dnsx, Subfinder, Amass, Katana, gau, waybackurls, tlsx, testssl.sh, WhatWeb, Nikto, ffuf, Feroxbuster, Gobuster, Dirsearch, Gowitness, Wafw00f, Sherlock, theHarvester, SpiderFoot, Assetfinder, Waymore, DNSRecon, DNSenum, Fierce, MassDNS, GoSpider, Hakrawler, ExifTool, Metagoofil, Unfurl, ASNmap, MapCIDR CDNCheck, Syft, Trivy, Grype и OSV-Scanner.

Краулер соблюдает robots.txt, читает sitemap.xml, ограничивает обход исходным host,
не следует cross-origin redirects и поддерживает настраиваемые пределы одного запуска.

### Реальное значение «без ключей»

Новые встроенные адаптеры CIRCL, FIRST EPSS, Feodo Tracker, Spamhaus DROP, FireHOL Level 1, ThreatHive, Blocklist.de и DShield не требуют API-ключей, подписки или пользовательского аккаунта. Публичные сервисы всё равно могут ограничивать частоту/объём запросов и менять условия доступа: это не обходится и не отключается. Кэш AEGIS соблюдает заявленные интервалы обновления; NVD также работает без ключа, но с более строгим интервалом запросов.

Полноценный глобальный поиск Shodan и Censys в список бесплатных источников не включён: эти API требуют аутентификации. Shodan InternetDB остаётся открытым lookup по IP, но не заменяет глобальный индекс. IPinfo без токена работает через legacy public endpoint с общей квотой 1 000 запросов/сутки; это не безлимитный источник.


Стандартный passive profile дополнительно включает NVD, CISA/NSA/CIA public advisories, CIRCL/FIRST EPSS, открытые IP feeds и Common Crawl. NVD без ключа работает с более осторожным интервалом; при отсутствии CPE или CVE-индикаторов источник помечается skipped, а не выдаёт пустую находку.

Для каждой seed-доменной записи профиль passive проверяет A/AAAA через DoH Cloudflare и Google, но не повторяет эту пару запросов по каждой найденной субдоменной записи. Common Crawl запускается отдельно от Wayback и обновляется не чаще раза в семь дней на домен. `gau` и `waybackurls` доступны как отдельные opt-in локальные адаптеры: они извлекают только исторические URL для seed-доменов, сохраняют URL/evidence, ограничивают размер вывода и не выполняют HTTP-запросы по найденным ссылкам. API-ключи и аккаунты самим бинарникам не требуются; публичные архивы сохраняют собственные ограничения.

Для OSV package matching создавай package assets с PURL, например `pkg:pypi/requests@2.31.0`, `pkg:npm/%40scope%2Fname@1.2.3` или `pkg:golang/github.com/example/module@v1.0.0`. AEGIS не угадывает package/version из баннера порта или названия веб-сервера.

Импорт SBOM (CycloneDX JSON, SPDX JSON или Syft JSON) создаёт package assets и append-only evidence:
```bash
python -m aegis sbom import "My Organization" ./bom.json
python -m aegis scan "My Organization"
```

Отдельный PURL можно добавить без SBOM:
```bash
python -m aegis seed "My Organization" package 'pkg:pypi/requests@2.31.0'
```

То же доступно через `POST /api/orgs/{org_id}/seeds` с `{"kind":"package","value":"pkg:pypi/requests@2.31.0"}`. Для SBOM импортёр использует только явные PURL; версии не выводятся из названий/баннеров. Размер входного SBOM ограничен 50 MiB, количество компонентов — 50 000.



Локальная инвентаризация пакетов:
```bash
python -m aegis tools
python -m aegis tools --json
python -m aegis sbom scan "My Organization" ./project-directory
python -m aegis scan "My Organization" --no-llm
```
`sbom scan` вызывает только локальный `syft dir:<path> -o cyclonedx-json`; Docker socket, контейнеры, registry images и remote image references не используются. Для ручного SBOM доступны CycloneDX JSON, SPDX JSON и Syft JSON через `python -m aegis sbom import ...` либо `POST /api/orgs/{org_id}/sbom` с JSON-документом в теле запроса. После импорта package PURL попадают в OSV.dev.


SSLBL корреляция включена в passive profile и не запускает активный probe. В `active/full` с `http_tls` AEGIS после получения TLS metadata повторно выполняет только локальную корреляцию по сохранённым SHA‑1 fingerprints. Совпадение добавляет узел `certificate_sha1` и evidence/edges, но не создаёт finding автоматически: сначала требуется разбор причины и привязка сертификата к конкретной службе.
