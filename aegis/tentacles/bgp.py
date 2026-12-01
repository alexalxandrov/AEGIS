"""BGP enrichment of IP assets.

This tentacle uses the RIPEstat ``as-overview`` endpoint to fetch the list of
announced prefixes for a given ASN.  The result is returned as a list of
``{"key": "bgp_prefixes", "value": [<prefix>, ...]}``.

Only minimal error handling is performed; any network error will return an
empty list to keep the rest of the pipeline working.
"""

from typing import Dict
from .base import BaseTentacle
from .ct import fetch_json
import socket
import requests


class BGP(BaseTentacle):
    """Stub BGP tentacle – returns empty result."""

    name = "bgp"
    active = False

    def run(self, target: str) -> Dict[str, str]:
        # Resolve target to IP
        try:
            ip = socket.gethostbyname(target)
        except Exception:
            ip = None
        if not ip:
            return {}
        url = f"https://stat.ripe.net/data/as-overview/data.json?resource={ip}"
        try:
            data = requests.get(url, timeout=10).json()
            prefixes = []
            if isinstance(data, dict):
                prefixes_list = data.get("data", {}).get("prefixes", [])
                if isinstance(prefixes_list, list):
                    for p in prefixes_list:
                        if isinstance(p, dict):
                            prefixes.append(p.get("prefix"))
                        else:
                            prefixes.append(str(p))
            return {"bgp_prefixes": ", ".join(prefixes)} if prefixes else {}
        except Exception:
            return {}

