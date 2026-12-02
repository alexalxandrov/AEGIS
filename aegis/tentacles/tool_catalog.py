"""Inventory of optional open-source reconnaissance binaries.

The tools run locally; this catalog performs detection only and never launches
scans. Most tools need no login/API key to execute, although some may expose
optional integrations or remote data providers that have separate credentials.
"""
from __future__ import annotations

import shutil

TOOLS = (
    {"name": "Nmap", "binary": "nmap", "mode": "active", "purpose": "TCP/UDP discovery and service metadata", "auth": "no API key/account; local installation required"},
    {"name": "Naabu", "binary": "naabu", "mode": "active", "purpose": "Fast TCP port discovery", "auth": "no API key/account; local installation required"},
    {"name": "Masscan", "binary": "masscan", "mode": "active", "purpose": "High-speed TCP port discovery", "auth": "no API key/account; local installation required"},
    {"name": "RustScan", "binary": "rustscan", "mode": "active", "purpose": "Port discovery with optional Nmap handoff", "auth": "no API key/account; local installation required"},
    {"name": "Nuclei", "binary": "nuclei", "mode": "active", "purpose": "Template-based security checks; use safe templates and authorized targets", "auth": "no API key/account for local templates; some remote integrations are optional"},
    {"name": "httpx", "binary": "httpx", "mode": "active", "purpose": "HTTP service metadata and technology hints", "auth": "no API key/account; local installation required"},
    {"name": "dnsx", "binary": "dnsx", "mode": "active", "purpose": "DNS record resolution and validation", "auth": "no API key/account; local installation required"},
    {"name": "Subfinder", "binary": "subfinder", "mode": "passive", "purpose": "Passive subdomain enumeration", "auth": "no account required; selected providers may need optional API keys"},
    {"name": "Amass", "binary": "amass", "mode": "passive", "purpose": "Passive attack-surface enumeration", "auth": "no account required for passive mode; some data sources use optional keys"},
    {"name": "Katana", "binary": "katana", "mode": "active", "purpose": "Web crawling and endpoint discovery", "auth": "no API key/account; local installation required"},
    {"name": "gau", "binary": "gau", "mode": "passive", "purpose": "Historical URLs from public archives", "auth": "no API key/account; local installation required"},
    {"name": "waybackurls", "binary": "waybackurls", "mode": "passive", "purpose": "Historical URL collection", "auth": "no API key/account; local installation required"},
    {"name": "tlsx", "binary": "tlsx", "mode": "active", "purpose": "TLS metadata and certificate probing", "auth": "no API key/account; local installation required"},
    {"name": "testssl.sh", "binary": "testssl.sh", "mode": "active", "purpose": "TLS protocol and configuration audit", "auth": "no API key/account; local installation required"},
    {"name": "WhatWeb", "binary": "whatweb", "mode": "active", "purpose": "Web technology fingerprinting", "auth": "no API key/account; local installation required"},
    {"name": "Nikto", "binary": "nikto", "mode": "active", "purpose": "Web server misconfiguration checks", "auth": "no API key/account; local installation required"},
    {"name": "ffuf", "binary": "ffuf", "mode": "active", "purpose": "Content discovery; explicit wordlists and authorization required", "auth": "no API key/account; local installation required"},
    {"name": "Feroxbuster", "binary": "feroxbuster", "mode": "active", "purpose": "Content discovery; explicit wordlists and authorization required", "auth": "no API key/account; local installation required"},
    {"name": "Gobuster", "binary": "gobuster", "mode": "active", "purpose": "DNS and web content discovery", "auth": "no API key/account; local installation required"},
    {"name": "Dirsearch", "binary": "dirsearch", "mode": "active", "purpose": "Web path discovery", "auth": "no API key/account; local installation required"},
    {"name": "Gowitness", "binary": "gowitness", "mode": "active", "purpose": "Web screenshot evidence", "auth": "no API key/account; local installation required"},
    {"name": "Wafw00f", "binary": "wafw00f", "mode": "active", "purpose": "Web application firewall fingerprinting", "auth": "no API key/account; local installation required"},
    {"name": "Sherlock", "binary": "sherlock", "mode": "passive", "purpose": "Public profile URL discovery", "auth": "no API key/account; platform behavior and rate limits still apply"},
    {"name": "theHarvester", "binary": "theHarvester", "mode": "passive", "purpose": "Public email/domain metadata aggregation", "auth": "no account required to install; many search engines need optional API keys"},
    {"name": "SpiderFoot", "binary": "sf", "mode": "passive", "purpose": "Modular OSINT collection", "auth": "local modules work without keys; many integrations require optional keys"},
)


def inventory():
    """Return all known tools with local installation state; make no network calls."""
    rows = []
    for item in TOOLS:
        path = shutil.which(item["binary"])
        rows.append({**item, "installed": bool(path), "path": path})
    return rows


def installed():
    return [row for row in inventory() if row["installed"]]


__all__ = ["TOOLS", "inventory", "installed"]
