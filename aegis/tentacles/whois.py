# aegis/tentacles/whois.py
"""WHOIS tentacle – retrieves registration information for a domain.

Uses the third‑party ``whois`` library which supports multiple WHOIS servers.
The result is stored as JSON string under the key ``whois_data``.
"""

import json
import logging
from typing import Dict

import whois

from .base import BaseTentacle

log = logging.getLogger("aegis.tentacles.whois")

class WHOISTentacle(BaseTentacle):
    name = "whois"
    mode = "passive"

    def run(self, target: str) -> Dict[str, str]:
        try:
            w = whois.whois(target)
            data = w if isinstance(w, dict) else w.__dict__
            # Convert datetime objects to ISO strings for JSON
            for k, v in data.items():
                if hasattr(v, "isoformat"):
                    data[k] = v.isoformat()
            return {"whois_data": json.dumps(data)}
        except Exception as e:
            log.debug("WHOIS lookup failed for %s: %s", target, e)
            return {"whois_error": str(e)}

# End of file
