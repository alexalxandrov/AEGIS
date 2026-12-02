#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Совместимая точка запуска единого агента AEGIS на Ollama.

Старый автономный GGUF-агент заменён единым runtime AEGIS. Модель,
инструменты сбора, база доказательств и мониторинг теперь работают через
один backend Ollama и один контур AEGIS.
"""
from __future__ import annotations

from aegis.agent import main


if __name__ == "__main__":
    raise SystemExit(main())
