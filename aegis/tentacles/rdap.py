# aegis/tentacles/rdap.py
"""RDAP tentacle – retrieves registration information for a domain or IP.

Uses the public RDAP API (https://rdap.org). For domains it queries
https://rdap.org/domain/<domain> and for IPs it queries
https://rdap.org/ip/<ip>. The JSON response is stored under the key
``rdap_data``.
"""

import json
import logging
from typing import Dict
import requests

from .base import BaseTentacle

log = logging.getLogger("aegis.tentacles.rdap")

class RDAPTentacle(BaseTentacle):
    name = "rdap"
    mode = "passive"

    def run(self, target: str) -> Dict[str, str]:
        # Determine if target is IP or domain
        def is_ip(t: str) -> bool:
            parts = t.split(".")
            if len(parts) != 4:
                return False
            return all(part.isdigit() and 0 <= int(part) <= 255 for part in parts)

        resource_type = "ip" if is_ip(target) else "domain"
        url = f"https://rdap.org/{resource_type}/{target}"
        try:
            resp = requests.get(url, timeout=10)
            resp.raise_for_status()
            data = resp.json()
            return {"rdap_data": json.dumps(data)}
        except Exception as e:
            log.debug("RDAP scan failed for %s – %s", target, e)
            return {"rdap_error": str(e)}

# End of file
