# AEGIS — Autonomous External Graph Intelligence System

AEGIS — локальная agentless EASM-система: пассивное обнаружение внешних активов, безопасные активные проверки только в подтверждённом scope, временной граф наблюдений, мониторинг изменений, объяснимые findings и локальный AI Analyst на Ollama.

Система работает со стороны оператора. На стороне организации не устанавливаются агенты, сенсоры или другое ПО. Данные и SQLite-хранилище остаются локальными; внешним службам отправляются только необходимые запросы к открытым источникам и разрешённым целям.

## Основные принципы

1. **Scope-first.** Новые активы получают состояние CANDIDATE. Активные probes разрешены только для VERIFIED. THIRD_PARTY исследуется пассивно, OUT_OF_SCOPE пропускается. Разрешение проверяется в engine непосредственно перед активным вызовом и записывается в action log.
2. **Evidence-first.** Наблюдения хранят источник, время, confidence и ссылку/хэш доказательства. Повтор одинакового значения обновляет last_confirmed; новая запись появляется при изменении значения.
3. **Passive first.** CT, DNS, RDAP/WHOIS, BGP/ASN, архивы и открытые репутационные источники дают первичную картину. Активные проверки включаются отдельно и ограничиваются scope.
4. **LLM is not the source of truth.** Ollama анализирует нормализованные данные и цитирует реальные asset/observation/finding IDs. LLM не создаёт факты и не запускает сетевые действия.
5. **Local-first, no Docker.** Python, SQLite, FastAPI, React/Vite и необязательная локальная Ollama. Для работы ядра не требуются Redis, облачная БД или платная подписка.

## Быстрый запуск

Требуется Python 3.10+.

    git clone https://github.com/alexalxandrov/AEGIS.git
    cd AEGIS
    python3 -m venv .venv
    source .venv/bin/activate
    python -m pip install -r requirements.txt
    python starter.py example.com --no-llm

На Windows PowerShell активируйте окружение командой .venv\Scripts\Activate.ps1.

Starter принимает несколько целей:

    python starter.py 127.0.0.1 1.1.1.1 8.8.8.8 --no-llm

По умолчанию выполняются только пассивные коллекторы. Loopback-адрес (например, 127.0.0.1) автоматически записывается как собственная локальная цель с методом подтверждения self. Остальные новые IP/домены остаются CANDIDATE. Публичные DNS-резолверы 1.1.1.1 и 8.8.8.8 не становятся вашими активами от факта их добавления в список.

### Активные проверки

    python starter.py 127.0.0.1 --active --no-llm

Флаг --active лишь добавляет активные щупальца в план. Он не подтверждает владение и не повышает scope. Engine пропускает активную тентаклю, если актив не VERIFIED или попал в exclusion. Для стороннего IP/домена запускайте активные проверки только при наличии разрешения владельца и предварительно зафиксированного VERIFIED scope. Не используйте публичные DNS-резолверы как тестовые цели для port scan, TLS/HTTP probes или DNS brute force.

В активных модулях есть сетевые проверки. Перед запуском изучите scope, лимиты и ограничения в concept.txt и roadmap.txt.

## Локальная конфигурация

- AEGIS_DATA — каталог БД и локальных данных (по умолчанию ./data).
- AEGIS_HOST / AEGIS_PORT — адрес и порт UI/API (по умолчанию 127.0.0.1:8000).
- OLLAMA_URL — адрес локальной/домашней Ollama (по умолчанию http://127.0.0.1:11434).
- AEGIS_MODEL — модель Ollama (по умолчанию gpt-oss:20b).
- AEGIS_UA — честный User-Agent для HTTP-коллекторов.

Не помещайте API-ключи, приватные данные или содержимое секретов в Git. Настройки секретов должны передаваться через окружение.

## Архитектура

- aegis/db.py — SQLite schema, миграции, observations, очередь.
- aegis/scope.py — состояния scope, exclusions и журнал активных решений.
- aegis/engine.py — реестр и центральный execution gate для щупалец.
- aegis/runner.py / aegis/jobs.py — сбор источников, scan runs и фоновые задачи.
- aegis/store.py, aegis/graph.py, aegis/diff.py — граф, история, изменения.
- aegis/ai_analyst.py, aegis/digest.py — локальный аналитик и цитируемые дайджесты.
- aegis/risk_engine.py — explainable risk scoring.
- aegis/api/ и web/ — FastAPI и React/Vite UI.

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
