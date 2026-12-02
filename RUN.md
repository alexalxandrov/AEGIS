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
- NVD CVE API 2.0 — CPE applicability enrichment; ключ необязателен.
- CISA KEV + CISA alerts RSS + публичный каталог NSA — без API-ключей.
- CIA FOIA Reading Room — только публичные declassified-документы, отдельная историческая коллекция, не live cyber threat feed.
- WHOIS — регистрационные метаданные без сохранения registrant/contact PII.
- Amass и Subfinder — optional локальные бинарники в passive режиме.

Краулер соблюдает robots.txt, читает sitemap.xml, ограничивает обход исходным host,
не следует cross-origin redirects и поддерживает настраиваемые пределы одного запуска.
