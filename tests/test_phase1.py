import unittest
from unittest.mock import patch
from dns.exception import Timeout as DnsTimeout
from dns.resolver import NXDOMAIN
from aegis import db, store, runner
from aegis.tentacles import ct, dns, email, cve
ROWS=[{"id":3,"name_value":"bad@a.test.com"},{"id":1,"name_value":"a.test.com\n*.test.com","issuer_name":"X"},{"id":2,"name_value":"mail.test.com\nevil.com"}]
class T(unittest.TestCase):
    def test_names(self):
        n=ct.names_from_rows(ROWS,"test.com"); self.assertEqual(set(n),{"a.test.com","test.com","mail.test.com"})
    def test_resolve_does_not_claim_agreement_when_a_resolver_times_out(self):
        def query(name, record_type, resolver):
            if resolver == "1.1.1.1":
                return ["192.0.2.10"]
            raise DnsTimeout

        result = dns.resolve("example.com", "A", ["1.1.1.1", "8.8.8.8"], query)
        self.assertEqual(result["values"], ["192.0.2.10"])
        self.assertFalse(result["agree"])
        self.assertEqual(result["errors"]["8.8.8.8"], "timeout")

    def test_resolve_treats_matching_nxdomain_as_consistent_negative_answer(self):
        def query(name, record_type, resolver):
            raise NXDOMAIN

        result = dns.resolve("missing.example", "A", ["1.1.1.1", "8.8.8.8"], query)
        self.assertEqual(result["values"], [])
        self.assertTrue(result["agree"])
        self.assertEqual(result["errors"]["1.1.1.1"], "nxdomain")
        self.assertEqual(result["errors"]["8.8.8.8"], "nxdomain")

    def test_resolve_disagree(self):
        f=lambda n,t,r:["1.1.1.1"] if r=="1.1.1.1" else ["2.2.2.2"]
        r=dns.resolve("x","A",["1.1.1.1","8.8.8.8"],f); self.assertFalse(r["agree"]); self.assertEqual(r["values"],["1.1.1.1","2.2.2.2"])
    def test_dedupe_run(self):
        c=db.connect(":memory:"); c.execute("INSERT INTO organization(name) VALUES('o')")
        store.upsert_asset(c,1,"domain","test.com",1,1,"VERIFIED"); c.execute("INSERT INTO seed(org_id,kind,value,verified) VALUES(1,'domain','test.com',1)")
        ctf=lambda c,a:[{"asset_value":n,"key":"ct_certs","value":sorted(v["certs"])} for n,v in ct.names_from_rows(ROWS,"test.com").items()]
        dnf=lambda c,a:[{"key":"dns_A","value":["9.9.9.9"],"agree":True}]
        ipf=lambda ip:[{"key":"bgp","value":{"prefix":"9.9.9.0/24","asns":[{"asn":13335,"holder":"CLOUDFLARENET"}]}}]; domf=lambda d:[{"key":"rdap","value":{"ns":[]}}]
        kw=dict(log=lambda *_:0,ct_fn=ctf,dns_fn=dnf,ip_fn=ipf,dom_fn=domf)
        with patch("aegis.runner.dns.resolve", side_effect=lambda *args, **kwargs: {"values": [], "agree": True}), \
             patch("aegis.runner.email_tentacle.check", return_value={"spf": None, "dmarc": None, "dkim": []}), \
             patch("aegis.runner.ti.query_domain", return_value=None), \
             patch("aegis.runner.passive_dns.lookup", return_value=[]):
            runner._dns_cache.clear()
            s1=runner.run_org(c,"o",**kw)
            s2=runner.run_org(c,"o",**kw)
            before_s3 = c.execute("SELECT COALESCE(MAX(id),0) FROM observation").fetchone()[0]
            s3=runner.run_org(c,"o",**kw)
            new_s3 = [dict(row) for row in c.execute(
                "SELECT id,asset_id,source,key,value,evidence_hash FROM observation WHERE id>? ORDER BY id",
                (before_s3,),
            )]
            all_ct = [dict(row) for row in c.execute(
                "SELECT id,asset_id,source,key,value,evidence_hash FROM observation WHERE source='ct' ORDER BY id"
            )]
        self.assertEqual(c.execute("SELECT scope FROM asset WHERE value='9.9.9.9'").fetchone()[0],"THIRD_PARTY")
        self.assertGreater(s1["obs_new"],0); self.assertEqual(s2["assets_new"],0); self.assertEqual(s3["obs_new"],0, f"stats={s3}, new_observations={new_s3}, all_ct={all_ct}"); self.assertEqual(s3["assets_new"],0)
        self.assertEqual(c.execute("SELECT count(*) FROM edge WHERE rel='certificate_name'").fetchone()[0],9)


class ConfiguredDnsResolverTests(unittest.TestCase):
    def test_cached_dns_uses_configured_resolvers_when_callers_pass_empty(self):
        runner._dns_cache.clear()
        with patch("aegis.runner.config.DNS_RESOLVERS", ("1.1.1.1", "8.8.8.8")), patch(
            "aegis.runner.dns.resolve",
            return_value={"values": ["192.0.2.7"], "errors": {}},
        ) as resolve:
            runner.cached_dns("example.com", "A", tuple())
        resolve.assert_called_once_with("example.com", "A", ("1.1.1.1", "8.8.8.8"))

class DnsCacheFailureTests(unittest.TestCase):
    def test_transient_resolver_errors_are_not_cached(self):
        runner._dns_cache.clear()
        with patch(
            "aegis.runner.dns.resolve",
            return_value={"values": [], "errors": {"system": "timeout"}},
        ) as resolve:
            first = runner.cached_dns("example.com", "A", tuple())
            second = runner.cached_dns("example.com", "A", tuple())
        self.assertEqual(first["errors"]["system"], "timeout")
        self.assertEqual(second["errors"]["system"], "timeout")
        self.assertEqual(resolve.call_count, 2)

class EmailPolicyEvidenceTests(unittest.TestCase):
    def test_dns_timeout_is_unknown_not_missing_policy(self):
        with patch(
            "aegis.tentacles.email.dnsmod.resolve",
            return_value={"values": [], "errors": {"system": "timeout"}},
        ):
            result = email.Email.check("example.com")
        self.assertEqual(result["spf"]["status"], "unknown")
        self.assertEqual(result["dmarc"]["status"], "unknown")

    def test_completed_empty_txt_queries_prove_missing_policy(self):
        with patch(
            "aegis.tentacles.email.dnsmod.resolve",
            return_value={"values": [], "errors": {"system": "no_answer"}},
        ):
            result = email.Email.check("example.com")
        self.assertEqual(result["spf"], {"status": "missing"})
        self.assertEqual(result["dmarc"], {"status": "missing"})



class PublicJsonFetcherTests(unittest.TestCase):
    class Response:
        def __init__(self, status, payload=b'{"ok":true}', headers=None):
            self.status_code = status
            self.payload = payload
            self.headers = headers or {}
            self.closed = False

        def raise_for_status(self):
            if self.status_code >= 400:
                import requests
                raise requests.HTTPError(
                    f"HTTP {self.status_code}",
                    response=type("ErrorResponse", (), {"status_code": self.status_code})(),
                )

        def iter_content(self, chunk_size=65536):
            yield self.payload

        def close(self):
            self.closed = True

    def test_fetch_json_retries_rate_limit_and_returns_json(self):
        first = self.Response(429, headers={"Retry-After": "0"})
        second = self.Response(200, b'{"data":{"ok":true}}', {"Content-Length": "21"})
        with (
            patch("aegis.tentacles.ct.requests.get", side_effect=[first, second]) as get,
            patch("aegis.tentacles.ct.time.sleep") as sleep,
        ):
            result = ct.fetch_json("https://rdap.org/domain/example.com")
        self.assertEqual(result, {"data": {"ok": True}})
        self.assertEqual(get.call_count, 2)
        self.assertTrue(first.closed)
        self.assertTrue(second.closed)
        self.assertEqual(sleep.call_count, 1)
        self.assertTrue(get.call_args.kwargs["stream"])

    def test_fetch_json_rejects_oversized_responses(self):
        response = self.Response(
            200, b'{"ok":true}', {"Content-Length": str(2048)}
        )
        with patch("aegis.tentacles.ct.requests.get", return_value=response):
            with self.assertRaisesRegex(ValueError, "exceeds"):
                ct.fetch_json("https://crt.sh/?q=example.com", max_bytes=1024)
        self.assertTrue(response.closed)

    def test_fetch_json_rejects_plain_http(self):
        with patch("aegis.tentacles.ct.requests.get") as get:
            with self.assertRaisesRegex(ValueError, "HTTPS"):
                ct.fetch_json("http://example.com/data.json")
        get.assert_not_called()



class NvdCveApiV2Tests(unittest.TestCase):
    CPE = "cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*"

    def test_lookup_cpe_uses_api_v2_and_extracts_cvss(self):
        payload = {
            "totalResults": 1,
            "resultsPerPage": 100,
            "vulnerabilities": [{
                "cve": {
                    "id": "CVE-2024-12345",
                    "descriptions": [{"lang": "en", "value": "Example vulnerability"}],
                    "metrics": {
                        "cvssMetricV31": [{
                            "cvssData": {
                                "baseScore": 9.8,
                                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                            },
                            "baseSeverity": "CRITICAL",
                        }]
                    },
                    "published": "2024-01-01T00:00:00.000",
                    "lastModified": "2024-01-02T00:00:00.000",
                    "vulnStatus": "Analyzed",
                }
            }],
        }
        with patch.dict("os.environ", {"NVD_API_KEY": "test-key"}), patch(
            "aegis.tentacles.cve.fetch_json", return_value=payload
        ) as fetch:
            result = cve.lookup_cpe(self.CPE)

        self.assertEqual(result["total_results"], 1)
        self.assertFalse(result["truncated"])
        self.assertEqual(result["items"][0]["id"], "CVE-2024-12345")
        self.assertEqual(result["items"][0]["cvss_score"], 9.8)
        self.assertEqual(result["items"][0]["cvss_severity"], "CRITICAL")
        self.assertIn("/cves/2.0?", fetch.call_args.args[0])
        self.assertIn("cpeName=", fetch.call_args.args[0])
        self.assertIn("isVulnerable=true", fetch.call_args.args[0])
        self.assertEqual(fetch.call_args.kwargs["headers"], {"apiKey": "test-key"})

    def test_lookup_cpe_rejects_wildcard_version_before_request(self):
        invalid_cpe = "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"
        with patch("aegis.tentacles.cve.fetch_json") as fetch:
            with self.assertRaisesRegex(ValueError, "version"):
                cve.lookup_cpe(invalid_cpe)
        fetch.assert_not_called()

    def test_lookup_keyword_uses_v2_endpoint(self):
        payload = {
            "totalResults": 1,
            "vulnerabilities": [{
                "cve": {
                    "id": "CVE-2025-7654",
                    "descriptions": [{"lang": "en", "value": "Keyword match"}],
                    "metrics": {},
                }
            }],
        }
        with patch("aegis.tentacles.cve.fetch_json", return_value=payload) as fetch:
            result = cve.lookup("Apache HTTP Server", "2.4.58")
        self.assertEqual(result[0]["id"], "CVE-2025-7654")
        self.assertIn("/cves/2.0?", fetch.call_args.args[0])
        self.assertIn("keywordSearch=", fetch.call_args.args[0])



class T2(unittest.TestCase):
    def test_fallback_system(self):
        f=lambda n,t,r: None if r!="system" else ["5.5.5.5"]
        r=dns.resolve("x","A",["1.1.1.1","8.8.8.8"],f); self.assertEqual(r["values"],["5.5.5.5"])

class T3(unittest.TestCase):
    def test_registrable(self):
        from aegis.tentacles.intel import registrable, is_third_party
        self.assertEqual(registrable("scanme.nmap.org"), "nmap.org"); self.assertEqual(registrable("a.b.example.co.uk"), "example.co.uk")
        self.assertFalse(is_third_party(63949, "AKAMAI-LINODE-AP Akamai Connected Cloud")); self.assertTrue(is_third_party(13335, ""))
if __name__=="__main__": unittest.main()
