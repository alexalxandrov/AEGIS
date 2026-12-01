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
