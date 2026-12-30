"""Unit tests for bounded network scanner helpers.

Scanner execution is mocked; tests never probe public addresses.
"""
import subprocess
from unittest.mock import patch

import pytest

from aegis.tentacles import network_scan
from aegis.tentacles.port_scan import PortScanTentacle


def test_run_network_scan_single_ip_is_mocked():
    completed = subprocess.CompletedProcess(
        args=["nmap"], returncode=0, stdout="<nmaprun><runstats><finished exit='success' /></runstats></nmaprun>", stderr=""
    )
    with patch(
        "aegis.tentacles.network_scan._which",
        side_effect=lambda tool: "/usr/bin/nmap" if tool == "nmap" else None,
    ), patch("aegis.tentacles.network_scan.subprocess.run", return_value=completed):
        assert network_scan.run_network_scan("192.0.2.10") == []


def test_nmap_malformed_xml_is_not_reported_as_a_complete_empty_scan():
    with pytest.raises(ValueError, match="malformed XML"):
        network_scan._parse_nmap_xml("<nmaprun><host>")


def test_nmap_xml_without_successful_completion_marker_is_rejected():
    with pytest.raises(ValueError, match="completion marker"):
        network_scan._parse_nmap_xml("<nmaprun><host /></nmaprun>")


def test_naabu_malformed_json_is_not_reported_as_a_complete_empty_scan():
    completed = subprocess.CompletedProcess(
        args=["naabu"], returncode=0, stdout="not-json\\n", stderr=""
    )
    with patch(
        "aegis.tentacles.network_scan._which",
        side_effect=lambda tool: "/usr/bin/naabu" if tool == "naabu" else None,
    ), patch("aegis.tentacles.network_scan.subprocess.run", return_value=completed):
        with pytest.raises(ValueError, match="malformed JSON"):
            network_scan.run_network_scan("192.0.2.10")


def test_detect_subnet_truncation():
    assert network_scan.detect_subnet("10.0.0.0/8", max_hosts=200) == "10.0.0.0/24"
    assert network_scan.detect_subnet("192.168.1.0/24") == "192.168.1.0/24"


def test_detect_subnet_handles_ipv6():
    assert network_scan.detect_subnet("2001:db8::/64", max_hosts=256) == "2001:db8::/120"


def test_scan_subnet_does_not_silently_skip_explicit_loopback_targets():
    with patch("aegis.tentacles.network_scan.run_network_scan", side_effect=lambda host, timeout: [{"host": host}]) as scan:
        ipv4 = network_scan.scan_subnet("127.0.0.0/30", max_hosts=2)
        ipv6 = network_scan.scan_subnet("::1/128", max_hosts=2)
    assert ipv4 == [{"host": "127.0.0.0"}, {"host": "127.0.0.1"}]
    assert ipv6 == [{"host": "::1"}]
    assert scan.call_count == 3


def test_port_scan_tentacle_uses_shared_bounded_adapter():
    with patch(
        "aegis.tentacles.port_scan.run_network_scan",
        return_value=[
            {"host": "192.0.2.10", "port": "443", "protocol": "tcp"},
            {"host": "192.0.2.10", "port": "80", "protocol": "tcp"},
        ],
    ) as scan:
        result = PortScanTentacle(None).run("192.0.2.10")
    scan.assert_called_once_with("192.0.2.10", timeout=30)
    assert result["scan_status"] == "completed"
    assert result["open_ports"] == [80, 443]


def test_port_scan_unavailable_is_not_reported_as_closed():
    with patch(
        "aegis.tentacles.port_scan.run_network_scan",
        side_effect=FileNotFoundError("nmap"),
    ):
        result = PortScanTentacle(None).run("192.0.2.10")
    assert result == {"scan_status": "unavailable", "error": "nmap"}


def test_scan_subnet_applies_hard_host_cap():
    with pytest.raises(ValueError):
        network_scan.scan_subnet("192.0.2.0/24", max_hosts=4097)


def test_scan_subnet_timeout_is_mocked():
    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd="nmap", timeout=0)

    with patch(
        "aegis.tentacles.network_scan._which",
        side_effect=lambda tool: "/usr/bin/nmap" if tool == "nmap" else None,
    ), patch("aegis.tentacles.network_scan.subprocess.run", side_effect=timeout):
        with pytest.raises(RuntimeError):
            network_scan.scan_subnet("192.0.2.10", max_hosts=1, timeout=0)
