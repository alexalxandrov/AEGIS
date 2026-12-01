# README.md
# AEGIS – Autonomous Edge Security System

AEGIS is a lightweight, **agent‑based** reconnaissance framework written in Python.  It is designed to run locally on a single machine, scan a target IP or domain, and produce a structured set of observations that can be later fed into an LLM for analysis.

## Features

* **Passive & active tentacles** – DNS, WHOIS, CT‑logs, port scan, TLS, HTTP, crawler.
* **SQLite storage** – all assets, observations and findings are persisted in a single database file.
* **Live console logs** – every step is printed to the terminal while it executes.
* **Plan‑driven execution** – JSON plans describe a sequence of tentacles.
* **Extensible** – add new tentacles by subclassing `BaseTentacle` and registering them.
* **Unit‑tested** – a small test suite ensures core components work.

## Installation

```bash
# clone the repo
git clone https://github.com/yourorg/aegis
cd aegis
# create venv (optional but recommended)
python3 -m venv .venv
source .venv/bin/activate
# install dependencies
pip install -r requirements.txt
# ensure required system libraries for dns & httpx are present
```

## Usage

```bash
# Run a scan on a domain or IP
python3 starter.py example.com
```

The scan will run all built‑in tentacles sequentially.  Results are written to `data/aegis.db`.

## Extending the Engine

To add a new tentacle:
1. Create a new module in `aegis/tentacles/`.
2. Subclass `BaseTentacle` and implement `run`.
3. In `aegis/engine.py`, register the tentacle (e.g. in `__init__`).
4. Add it to the default plan in `starter.py` if desired.

## Testing

```bash
pytest
```

The test suite covers the engine’s CRUD operations and a dummy tentacle.

## Contributing

Feel free to submit PRs.  Please follow the style guidelines and add tests for any new functionality.

---

© 2026 AEGIS Contributors.  MIT License.
