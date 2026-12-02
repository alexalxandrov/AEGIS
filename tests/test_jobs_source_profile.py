from aegis import jobs


def test_default_job_source_profile_uses_local_first_adapters():
    passive = set(jobs._default_sources("passive"))
    assert passive == {
        "crt.sh",
        "dns",
        "email_policy",
        "local_ip2asn",
        "local_rir_stats",
        "local_geoip",
        "sslbl_cert",
        "nvd",
        "gov_advisories",
        "vuln_intel",
        "osv_packages",
        "public_feeds",
    }


def test_active_job_profile_adds_only_operator_selected_active_collectors():
    passive = set(jobs._default_sources("passive"))
    active = set(jobs._default_sources("active"))
    assert active == passive | {"http_tls", "network_scan"}


def test_retired_provider_and_archive_adapters_are_not_defaulted():
    retired = {
        "wayback", "common_crawl", "doh", "rdap", "ripestat",
        "internetdb", "ipinfo", "team_cymru", "whois",
        "subfinder", "assetfinder", "amass", "gau", "waybackurls",
    }
    assert retired.isdisjoint(jobs._default_sources("passive"))
    assert retired.isdisjoint(jobs._default_sources("full"))
