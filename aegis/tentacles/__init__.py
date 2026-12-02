# aegis/tentacles/__init__.py
"""Package exposing all built‑in tentacles.

Each tentacle is a subclass of :class:`aegis.tentacles.base.BaseTentacle`.
The registry in :class:`aegis.engine.AEGISEngine` automatically imports
sub‑modules in this package, so you can refer to a tentacle by its ``name``.
"""

from .base import BaseTentacle
from .dns import DNSTentacle, ActiveDNSBruteTentacle
from .whois import WHOISTentacle
from .port_scan import PortScanTentacle
from .tls import TLSTentacle
from .http import HTTPTentacle
from .crawler import CrawlerTentacle
from .ct import CTLogsTentacle
from .bgp import BGP
from .rdap import RDAPTentacle
from .wayback import Wayback

__all__ = [
    "BaseTentacle",
    "DNSTentacle",
    "ActiveDNSBruteTentacle",
    "WHOISTentacle",
    "PortScanTentacle",
    "TLSTentacle",
    "HTTPTentacle",
    "CrawlerTentacle",
    "CTLogsTentacle",
    "BGP",
    "RDAPTentacle",
    "Wayback",
]
