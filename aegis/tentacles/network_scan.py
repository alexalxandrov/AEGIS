"""Bounded, scope-authorized network scanning helpers.

This module fails closed: every active command needs a callback that delegates
to the central AEGIS scope policy. Passive discovery must use passive sources
instead of these command wrappers.
"""
from __future__ import annotations

import ipaddress
import json
import shutil
import subprocess
import xml.etree.ElementTree as ET
from itertools import islice
from typing import Callable, Dict, List


Authorizer = Callable[[str, str], bool]


def _which(command: str) -> str | None:
    return shutil.which(command)


def _require_authorized(target: str, action: str, authorize: Authorizer | None) -> None:
    """Fail closed unless the central scope policy explicitly permits a target."""
    if not callable(authorize):
        raise PermissionError(
            f"{action} requires a central scope authorization callback for {target}"
        )
    if authorize(target, action) is not True:
        raise PermissionError(f"{action} denied by scope policy for {target}")


def _run_tool(
    command: str,
    arguments: list[str],
    timeout: int | None = 30,
    input_text: str | None = None,
) -> str:
    executable = _which(command)
    if not executable:
        raise FileNotFoundError(command)
    bounded_timeout = 30 if timeout is None else max(1, min(int(timeout), 180))
    try:
        result = subprocess.run(
            [executable, *arguments],
            input=input_text,
            text=True,
            capture_output=True,
            timeout=bounded_timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"{command} timed out after {bounded_timeout}s") from exc
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        raise RuntimeError(f"{command} exited with status {result.returncode}: {detail[:500]}")
    return result.stdout or ""


def detect_subnet(cidr: str, max_hosts: int | None = None) -> str:
    """Return a deterministic subnet with no more than max_hosts addresses."""
    network = ipaddress.ip_network(cidr, strict=False)
    if max_hosts is None:
        return str(network)
    if max_hosts < 1:
        raise ValueError("max_hosts must be positive")
    if network.num_addresses <= max_hosts:
        return str(network)
    host_bits = max(0, (max_hosts - 1).bit_length())
    new_prefix = max(network.prefixlen, network.max_prefixlen - host_bits)
    if new_prefix <= network.prefixlen:
        return str(network)
    return str(next(network.subnets(new_prefix=new_prefix)))


def _is_loopback(network: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    """Skip a subnet wholly contained in a loopback range."""
    loopback = (
        ipaddress.ip_network("127.0.0.0/8")
        if network.version == 4 else ipaddress.ip_network("::1/128")
    )
    return network.subnet_of(loopback)


def _parse_nmap_xml(payload: str) -> List[Dict[str, str]]:
    results: List[Dict[str, str]] = []
    try:
        root = ET.fromstring(payload or "<nmaprun />")
    except ET.ParseError:
        return results
    for host in root.findall("host"):
        address = host.find("address")
        host_value = address.attrib.get("addr", "") if address is not None else ""
        for port in host.findall("./ports/port"):
            state = port.find("state")
            if state is None or state.attrib.get("state") != "open":
                continue
            service = port.find("service")
            results.append({
                "host": host_value,
                "port": port.attrib.get("portid", ""),
                "protocol": port.attrib.get("protocol", ""),
                "service": service.attrib.get("name", "") if service is not None else "",
                "product": service.attrib.get("product", "") if service is not None else "",
                "version": service.attrib.get("version", "") if service is not None else "",
            })
    return results


def run_network_scan(
    target: str,
    timeout: int | None = 30,
    *,
    authorize: Authorizer | None = None,
) -> List[Dict[str, str]]:
    """Run a bounded top-ports scan against one previously authorized target."""
    _require_authorized(target, "port_scan", authorize)
    naabu = _which("naabu")
    nmap = _which("nmap")
    if naabu:
        output = _run_tool(
            "naabu",
            ["-host", target, "-top-ports", "100", "-json", "-silent"],
            timeout,
        )
        results: List[Dict[str, str]] = []
        for line in output.splitlines():
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            results.append({
                "host": str(item.get("host") or item.get("ip") or target),
                "port": str(item.get("port") or ""),
                "protocol": str(item.get("protocol") or "tcp"),
                "service": str(item.get("service") or ""),
                "product": "",
                "version": "",
            })
        return results
    if nmap:
        output = _run_tool(
            "nmap",
            ["-Pn", "-n", "-sT", "-p", "1-1024", "--open", "-oX", "-", target],
            timeout,
        )
        return _parse_nmap_xml(output)
    raise FileNotFoundError("Neither naabu nor nmap is installed")


def scan_subnet(
    subnet: str,
    max_hosts: int | None = 256,
    timeout: int | None = 30,
    *,
    authorize: Authorizer | None = None,
) -> List[Dict[str, str]]:
    """Scan at most 4096 hosts; authorize every individual IP before execution."""
    limit = 256 if max_hosts is None else int(max_hosts)
    if not 1 <= limit <= 4096:
        raise ValueError("max_hosts must be between 1 and 4096")
    requested = ipaddress.ip_network(subnet, strict=False)
    if _is_loopback(requested):
        return []
    bounded = ipaddress.ip_network(detect_subnet(str(requested), limit), strict=False)
    hosts = [str(host) for host in islice(bounded.hosts(), limit)]
    if bounded.num_addresses == 1:
        hosts = [str(bounded.network_address)]
    results: List[Dict[str, str]] = []
    for host in hosts:
        results.extend(run_network_scan(host, timeout=timeout, authorize=authorize))
    return results


def nmap_scan(
    target: str,
    timeout: int | None = 30,
    *,
    authorize: Authorizer | None = None,
) -> List[Dict[str, str]]:
    """Run an authorized service/version scan with nmap."""
    _require_authorized(target, "service_scan", authorize)
    output = _run_tool(
        "nmap", ["-Pn", "-n", "-sV", "-p", "1-1024", "--open", "-oX", "-", target], timeout
    )
    return _parse_nmap_xml(output)


def sslscan_scan(
    target: str,
    timeout: int | None = 30,
    *,
    authorize: Authorizer | None = None,
) -> List[Dict[str, str]]:
    """Run sslscan only for an explicitly authorized host."""
    _require_authorized(target, "tls_scan", authorize)
    output = _run_tool("sslscan", ["--no-colour", "--no-failed", target], timeout)
    return [{"host": target, "output": output[:20000]}] if output.strip() else []


def dns_records_scan(
    target: str,
    timeout: int | None = 30,
    *,
    authorize: Authorizer | None = None,
) -> List[Dict[str, str]]:
    """Run a direct dig query only after a scope decision."""
    _require_authorized(target, "dns_query", authorize)
    output = _run_tool(
        "dig", ["+time=3", "+tries=1", "+nocmd", "+noall", "+answer", target], timeout
    )
    return [{"host": target, "answer": line.strip()} for line in output.splitlines() if line.strip()]


def traceroute_scan(
    target: str,
    timeout: int | None = 30,
    *,
    authorize: Authorizer | None = None,
) -> List[Dict[str, str]]:
    """Run traceroute only after an explicit scope decision."""
    _require_authorized(target, "traceroute", authorize)
    executable = _which("traceroute") or _which("tracepath")
    if not executable:
        raise FileNotFoundError("traceroute")
    command = "traceroute" if executable.endswith("traceroute") else "tracepath"
    args = ["-n", target] if command == "traceroute" else ["-n", target]
    output = _run_tool(command, args, timeout)
    return [{"host": target, "hop": line.strip()} for line in output.splitlines() if line.strip()]


def run_scan(
    target: str,
    run_id: int | None = None,
    timeout: int | None = 30,
    *,
    authorize: Authorizer | None = None,
) -> list[dict[str, str]]:
    """Run the active scanner suite; each helper makes its own authorization call."""
    results: list[dict[str, str]] = []
    for collector in (nmap_scan, sslscan_scan, dns_records_scan, traceroute_scan):
        try:
            results.extend(collector(target, timeout=timeout, authorize=authorize))
        except FileNotFoundError:
            continue
    return results


__all__ = [
    "detect_subnet", "scan_subnet", "run_network_scan", "nmap_scan",
    "sslscan_scan", "dns_records_scan", "traceroute_scan", "run_scan",
]
