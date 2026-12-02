"""Unit tests for scope-gated network scanner helpers.

All scanner execution is mocked; tests never probe a public address.
"""
import subprocess
from unittest.mock import patch

import pytest

from aegis.tentacles import network_scan

ALLOW = lambda target, action: True


def test_run_network_scan_requires_authorizer():
    with pytest.raises(PermissionError):
        network_scan.run_network_scan("192.0.2.10")


def test_run_network_scan_single_ip_is_mocked():
    completed = subprocess.CompletedProcess(
        args=["nmap"], returncode=0, stdout="<nmaprun></nmaprun>", stderr=""
    )
    with patch(
        "aegis.tentacles.network_scan._which",
        side_effect=lambda tool: "/usr/bin/nmap" if tool == "nmap" else None,
    ), patch("aegis.tentacles.network_scan.subprocess.run", return_value=completed):
        assert network_scan.run_network_scan("192.0.2.10", authorize=ALLOW) == []


def test_detect_subnet_truncation():
    assert network_scan.detect_subnet("10.0.0.0/8", max_hosts=200) == "10.0.0.0/24"
    assert network_scan.detect_subnet("192.168.1.0/24") == "192.168.1.0/24"


def test_detect_subnet_handles_ipv6():
    assert network_scan.detect_subnet("2001:db8::/64", max_hosts=256) == "2001:db8::/120"


def test_scan_subnet_loopback_avoidance_without_network():
    assert network_scan.scan_subnet("127.0.0.0/30", max_hosts=2) == []
    assert network_scan.scan_subnet("::1/128", max_hosts=2) == []


def test_scan_subnet_requires_authorizer():
    with pytest.raises(PermissionError):
        network_scan.scan_subnet("192.0.2.10", max_hosts=1)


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
            network_scan.scan_subnet(
                "192.0.2.10", max_hosts=1, timeout=0, authorize=ALLOW
            )
