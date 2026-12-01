# Memory files for new code components
---
name: engine
description: Core orchestration engine that loads plans and runs tentacles
metadata:
  type: project
---
Engine handles plan execution, asset creation, observation persistence, and
tentacle registration.  It uses a SQLite database (see :mod:`aegis.db`).
---
name: db
description: SQLite helper for assets, observations, findings and state
metadata:
  type: project
---
Provides connection logic and schema initialization.
---
name: dns-tentacle
description: Passive DNS resolution using dnspython
metadata:
  type: project
---
---
name: whois-tentacle
description: WHOIS lookup via python‑whois
metadata:
  type: project
---
---
name: port-scan-tentacle
description: Simple TCP port scanner using socket
metadata:
  type: project
---
---
name: tls-tentacle
description: TLS certificate collector via ssl and socket
metadata:
  type: project
---
---
name: http-tentacle
description: Lightweight HTTP probe using httpx
metadata:
  type: project
---
---
name: crawler-tentacle
description: Simple HTML crawler that stores raw pages
metadata:
  type: project
---
---
name: ct-logs-tentacle
description: Certificate Transparency queries via crt.sh
metadata:
  type: project
---
