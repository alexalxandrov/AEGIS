# aegis/tentacles/ct.py
"""Certificate Transparency logs tentacle.

It queries the public crt.sh API for a domain and extracts all
unique subdomains.  The results are stored under the key
``"ct_subdomains"`` as a comma‑separated list.
"""

import json
import logging
import requests
from typing import Dict

def fetch_json(url: str):
    resp = requests.get(url, timeout=10)
    resp.raise_for_status()
    return resp.json()

from .base import BaseTentacle

log = logging.getLogger("aegis.tentacles.ct")


def names_from_rows(rows, domain: str):
    """Normalize crt.sh name_value rows to in-scope DNS names and certificates."""
    import ipaddress

    root = domain.strip().lower().rstrip(".")
    found = {}
    for row in rows or []:
        raw = str(row.get("name_value") or "").strip()
        for candidate in raw.splitlines():
            name = candidate.strip().lower().rstrip(".").lstrip("*.")
            if not name or "@" in name or "/" in name:
                continue
            try:
                ipaddress.ip_address(name)
                continue
            except ValueError:
                pass
            if name == root or name.endswith("." + root):
                entry = found.setdefault(name, {"certs": []})
                entry["certs"].append(dict(row))
    for entry in found.values():
        entry["certs"].sort(key=lambda item: str(item.get("id", "")))
    return found


class CTLogsTentacle(BaseTentacle):
    name = "ct_logs"
    mode = "passive"

    def run(self, target: str) -> Dict[str, str]:
        url = "https://crt.sh/?q=%25." + target + "&output=json"
        try:
            resp = requests.get(url, timeout=10)
            resp.raise_for_status()
            data = resp.json()
            subdomains = {item.get("name_value") for item in data}
            subdomains.discard(None)
            return {"ct_subdomains": ", ".join(sorted(subdomains))}
        except Exception as e:
            log.debug("CT scan failed for %s – %s", target, e)
            return {"ct_error": str(e)}

# End of file
