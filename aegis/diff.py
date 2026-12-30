"""Diff по истории наблюдений: что появилось/изменилось с момента since. Правила -> findings."""
import ipaddress
import json, time
from .finding_identity import DEFAULT_RULE_VERSION, finding_identity_key
from .finding_rules import is_source_diagnostic, resolve_classification
from datetime import datetime, timezone

# Inventory of the current event producers in classify(), compute() and
# static_checks(). The rule catalogue is tested against this set so a new
# producer cannot silently fall back to an unclassified/missing rule.
PRODUCER_RULE_KINDS = frozenset({
    "DNS_NEW", "DNS_CHANGE", "NS_CHANGE", "MX_CHANGE", "TXT_CHANGE",
    "CNAME_CHANGE", "PORTS_SEEN", "NEW_PORT", "PORT_CLOSED", "NEW_VULN",
    "ASN_CHANGE", "RDAP_NS_CHANGE", "RDAP_STATUS", "CERT_ISSUER_CHANGE",
    "CERT_CHANGE", "HEADER_REMOVED", "HTTP_STATUS_CHANGE", "SERVER_CHANGE",
    "NEW_CERTS", "DNS_A_PRESENT", "DNS_AAAA_PRESENT", "NO_SPF", "NO_DMARC",
    "DOMAIN_EXPIRING", "TLS_INVALID", "CERT_EXPIRING", "NO_HSTS",
    "NO_HTTPS_REDIRECT", "NEW_ASSET",
})

def _j(v):
    try: return json.loads(v)
    except Exception: return v

def _days_left(iso):
    try:
        d = datetime.fromisoformat(iso.replace("Z", "+00:00")); return (d - datetime.now(timezone.utc)).days
    except Exception: return None

def classify(asset, key, old, new):
    """Возвращает (kind, severity, text) или None."""
    n = asset["value"]
    if old is None:
        if key in ("dns_A", "dns_AAAA") : return ("DNS_NEW", "info", f"{n}: появилась {key[4:]} {new}")
        if key == "internetdb" and new.get("ports"): return ("PORTS_SEEN", "info", f"{n}: порты {new['ports']}")
        return None
    if key in ("dns_A", "dns_AAAA"): return ("DNS_CHANGE", "medium", f"{n}: {key[4:]} {old} -> {new}")
    if key == "dns_NS": return ("NS_CHANGE", "high", f"{n}: NS {old} -> {new}")
    if key == "dns_MX": return ("MX_CHANGE", "medium", f"{n}: MX {old} -> {new}")
    if key == "dns_TXT": return ("TXT_CHANGE", "low", f"{n}: TXT изменён")
    if key == "dns_CNAME": return ("CNAME_CHANGE", "medium", f"{n}: CNAME {old} -> {new}")
    if key == "internetdb":
        op, np_ = set(old.get("ports", [])), set(new.get("ports", []))
        if np_ - op: return ("NEW_PORT", "high", f"{n}: новые порты {sorted(np_ - op)}")
        if op - np_: return ("PORT_CLOSED", "info", f"{n}: закрылись {sorted(op - np_)}")
        if set(new.get("vulns", [])) - set(old.get("vulns", [])): return ("NEW_VULN", "high", f"{n}: новые CVE {sorted(set(new['vulns']) - set(old.get('vulns', [])))}")
    if key == "bgp":
        oa, na = {x["asn"] for x in old["asns"]}, {x["asn"] for x in new["asns"]}
        if oa != na: return ("ASN_CHANGE", "high", f"{n}: ASN {sorted(oa)} -> {sorted(na)}")
    if key == "rdap" and new:
        if old.get("ns") != new.get("ns"): return ("RDAP_NS_CHANGE", "high", f"{n}: NS в RDAP {old.get('ns')} -> {new.get('ns')}")
        if old.get("status") != new.get("status"): return ("RDAP_STATUS", "medium", f"{n}: статус {old.get('status')} -> {new.get('status')}")
    if key == "tls" and old.get("valid") and new.get("valid"):
        if old.get("issuer") != new.get("issuer"): return ("CERT_ISSUER_CHANGE", "medium", f"{n}: издатель {old.get('issuer')} -> {new.get('issuer')}")
        if old.get("serial") != new.get("serial"): return ("CERT_CHANGE", "info", f"{n}: сертификат обновлён")
    if key in ("http_443", "http_80") and "sec" in old and "sec" in new:
        lost = [k for k, v in old["sec"].items() if v and not new["sec"].get(k)]
        if lost: return ("HEADER_REMOVED", "medium", f"{n}: пропали заголовки {lost}")
        if old.get("status") != new.get("status"): return ("HTTP_STATUS_CHANGE", "low", f"{n}: {key} статус {old.get('status')} -> {new.get('status')}")
        if old.get("server") != new.get("server"): return ("SERVER_CHANGE", "low", f"{n}: Server {old.get('server')!r} -> {new.get('server')!r}")
    if key == "ct_certs": return ("NEW_CERTS", "info", f"{n}: новые сертификаты ({len(new)} всего)")
    return None

def static_checks(c, org_id):
    """Не требует истории: срок домена, email-защита."""
    out = []
    for r in c.execute("SELECT a.id,a.value FROM asset a JOIN seed s ON s.org_id=a.org_id AND s.value=a.value WHERE a.org_id=?", (org_id,)):
        spf = c.execute("SELECT id,value FROM observation WHERE asset_id=? AND key='spf' ORDER BY id DESC LIMIT 1", (r["id"],)).fetchone()
        dmarc = c.execute("SELECT id,value FROM observation WHERE asset_id=? AND key='dmarc' ORDER BY id DESC LIMIT 1", (r["id"],)).fetchone()
        # No observation means "not checked", not "missing". Absence findings
        # are emitted only when a collector explicitly recorded a negative result.
        spf_value = _j(spf["value"]) if spf is not None else None
        dmarc_value = _j(dmarc["value"]) if dmarc is not None else None
        if isinstance(spf_value, dict) and spf_value.get("status") == "missing":
            out.append({"asset_id": r["id"], "kind": "NO_SPF", "severity": "medium", "text": f"{r['value']}: нет SPF-записи", "obs": [spf["id"]]})
        if isinstance(dmarc_value, dict) and dmarc_value.get("status") == "missing":
            out.append({"asset_id": r["id"], "kind": "NO_DMARC", "severity": "medium", "text": f"{r['value']}: нет DMARC-записи (возможен спуфинг писем)", "obs": [dmarc["id"]]})
    for r in c.execute("SELECT a.id,a.value,o.id observation_id,o.value v FROM asset a JOIN observation o ON o.asset_id=a.id AND o.key='rdap' "
                       "WHERE a.org_id=? AND o.id=(SELECT MAX(id) FROM observation WHERE asset_id=a.id AND key='rdap')", (org_id,)):
        v = _j(r["v"]); d = _days_left(v.get("expires")) if isinstance(v, dict) else None
        if d is not None and d < 30:
            out.append({"asset_id": r["id"], "kind": "DOMAIN_EXPIRING", "severity": "high" if d >= 0 else "critical",
                        "text": f"{r['value']}: домен истекает через {d} дн.", "obs": [r["observation_id"]]})
    for r in c.execute("SELECT a.id,a.value,o.id observation_id,o.key,o.value v FROM asset a JOIN observation o ON o.asset_id=a.id AND o.source='web' "
                       "WHERE a.org_id=? AND o.id=(SELECT MAX(id) FROM observation WHERE asset_id=a.id AND source='web' AND key=o.key)", (org_id,)):
        v = _j(r["v"]); n = r["value"]
        if not isinstance(v, dict):
            continue
        def add(kind, severity, text):
            out.append({"asset_id": r["id"], "kind": kind, "severity": severity,
                        "text": f"{n}: {text}", "obs": [r["observation_id"]]})
        if r["key"] == "tls":
            if not v.get("valid"): add("TLS_INVALID", "high", f"сертификат не проходит проверку ({v.get('error')})")
            else:
                d = _days_left(v.get("not_after"))
                if d is not None and d < 21: add("CERT_EXPIRING", "critical" if d < 0 else "high", f"сертификат истекает через {d} дн.")
        elif r["key"] == "http_443" and v.get("sec") is not None and not v["sec"].get("hsts"): add("NO_HSTS", "low", "нет HSTS")
        elif r["key"] == "http_80" and v.get("status") and not (300 <= v["status"] < 400 and str(v.get("location", "")).startswith("https")):
            add("NO_HTTPS_REDIRECT", "medium", "HTTP :80 не перенаправляет на HTTPS")
    return out


def mark_baseline(c, org_id):
    """Snapshot the inventory time and baseline all currently open findings."""
    baseline_at = time.time()
    count = c.execute(
        """UPDATE finding SET state='baseline' WHERE state='open'
           AND asset_id IN (SELECT id FROM asset WHERE org_id=?)""",
        (org_id,),
    ).rowcount
    key = f"baseline_at:org:{int(org_id)}"
    c.execute(
        """INSERT INTO state(key,value) VALUES(?,?)
           ON CONFLICT(key) DO UPDATE SET value=excluded.value""",
        (key, str(baseline_at)),
    )
    return count

def compute(c, org_id, since):
    ev = []
    rows = c.execute("SELECT o.*,a.value aval,a.kind akind,a.scope FROM observation o JOIN asset a ON a.id=o.asset_id "
                     "WHERE a.org_id=? AND o.first_seen>=? ORDER BY o.id", (org_id, since)).fetchall()
    for o in rows:
        prev = c.execute("SELECT value FROM observation WHERE asset_id=? AND source=? AND key=? AND id<? ORDER BY id DESC LIMIT 1",
                         (o["asset_id"], o["source"], o["key"], o["id"])).fetchone()
        old_value = _j(prev["value"]) if prev else None
        new_value = _j(o["value"])

        # A/AAAA observations are per-record facts with independent identities.
        # Each RRset has a separately validated source evaluation and absence proof.
        dns_source = str(o["source"] or "").lower()
        dns_rrtype = {"dns_a": "A", "dns_aaaa": "AAAA"}.get(dns_source)
        if dns_rrtype and o["akind"] == "domain":
            try:
                address = ipaddress.ip_address(str(o["key"]).strip())
            except ValueError:
                address = None
            expected_version = 4 if dns_rrtype == "A" else 6
            if (
                address is not None and address.version == expected_version
                and str(new_value).strip() == str(address)
            ):
                kind = f"DNS_{dns_rrtype}_PRESENT"
                ev.append({
                    "asset_id": int(o["asset_id"]),
                    "kind": kind,
                    "severity": "info",
                    "text": f"{o['aval']}: активная {dns_rrtype}-запись {address}",
                    "obs": [int(o["id"])],
                    "identity": {"rrtype": dns_rrtype, "value": str(address)},
                })
            continue

        # One InternetDB snapshot can add/remove several ports and introduce
        # several CVEs at once. Keep every rule instance independently keyed.
        if old_value is not None and o["key"] == "internetdb":
            old_ports = set((old_value or {}).get("ports", []))
            new_ports = set((new_value or {}).get("ports", []))
            for port in sorted(new_ports - old_ports, key=lambda value: str(value)):
                ev.append({
                    "asset_id": o["asset_id"], "kind": "NEW_PORT",
                    "severity": "high",
                    "text": f"{o['aval']}: появился новый порт {port}",
                    "obs": [o["id"]], "identity": {"port": port},
                })
            for port in sorted(old_ports - new_ports, key=lambda value: str(value)):
                ev.append({
                    "asset_id": o["asset_id"], "kind": "PORT_CLOSED",
                    "severity": "info",
                    "text": f"{o['aval']}: закрылся порт {port}",
                    "obs": [o["id"]], "identity": {"port": port},
                })
            old_vulns = set((old_value or {}).get("vulns", []))
            new_vulns = set((new_value or {}).get("vulns", []))
            for cve in sorted(new_vulns - old_vulns):
                ev.append({
                    "asset_id": o["asset_id"], "kind": "NEW_VULN",
                    "severity": "high",
                    "text": f"{o['aval']}: обнаружена новая уязвимость {cve}",
                    "obs": [o["id"]], "identity": {"cve": cve},
                })
            continue

        r = classify({"value": o["aval"]}, o["key"], old_value, new_value)
        if not r:
            continue
        if r[0] == "HEADER_REMOVED":
            old_sec = (old_value or {}).get("sec") or {}
            new_sec = (new_value or {}).get("sec") or {}
            removed_headers = sorted(
                key for key, value in old_sec.items()
                if value and not new_sec.get(key)
            )
            for header in removed_headers:
                ev.append({
                    "asset_id": o["asset_id"], "kind": "HEADER_REMOVED",
                    "severity": r[1],
                    "text": f"{o['aval']}: пропал security header {header}",
                    "obs": [o["id"]], "identity": {"header": header},
                })
            continue
        ev.append({
            "asset_id": o["asset_id"], "kind": r[0], "severity": r[1],
            "text": r[2], "obs": [o["id"]],
        })
    baseline = c.execute(
        "SELECT value FROM state WHERE key=?", (f"baseline_at:org:{int(org_id)}",)
    ).fetchone()
    try:
        baseline_at = float(baseline["value"]) if baseline else None
    except (TypeError, ValueError):
        baseline_at = None
    if baseline_at is None:
        assets = c.execute(
            "SELECT * FROM asset WHERE org_id=? AND first_seen>=? AND kind IN ('domain','ip')",
            (org_id, since),
        ).fetchall()
    else:
        assets = c.execute(
            """SELECT * FROM asset WHERE org_id=? AND first_seen>=? AND first_seen>?
               AND kind IN ('domain','ip')""",
            (org_id, since, baseline_at),
        ).fetchall()
    for a in assets:
        ev.append({"asset_id": a["id"], "kind": "NEW_ASSET", "severity": "info", "text": f"новый актив {a['kind']} {a['value']}", "obs": []})
    return ev + static_checks(c, org_id)

def save(c, events):
    """Persist classified findings by stable rule identity and evidence provenance."""
    persisted = []
    for event in events:
        if is_source_diagnostic(event):
            # Collector/source failures describe observation quality, not target
            # state. They belong in scan_task/source diagnostics, never findings.
            continue
        asset_id = int(event["asset_id"])
        kind = str(event.get("kind") or "legacy").strip().upper()
        hypothesis_value = event.get("is_hypothesis", False)
        if isinstance(hypothesis_value, bool):
            is_hypothesis = hypothesis_value
        elif hypothesis_value in (0, 1):
            is_hypothesis = bool(hypothesis_value)
        else:
            raise ValueError("is_hypothesis must be a boolean")
        classification = resolve_classification(
            kind,
            classification=event.get("classification"),
            proof_class=event.get("proof_class"),
            rule_version=event.get("rule_version"),
            is_hypothesis=is_hypothesis,
        )
        evidence_ids = []
        for candidate in event.get("obs") or []:
            if isinstance(candidate, bool):
                continue
            if isinstance(candidate, int):
                observation_id = candidate
            elif isinstance(candidate, str) and candidate.isdecimal():
                observation_id = int(candidate)
            else:
                continue
            exists = c.execute(
                "SELECT 1 FROM observation WHERE id=? AND asset_id=?",
                (observation_id, asset_id),
            ).fetchone()
            if exists and observation_id not in evidence_ids:
                evidence_ids.append(observation_id)
        if not evidence_ids:
            # An uncorroborated change event is not a persistent security finding.
            continue

        evidence_ids.sort()
        evidence_json = json.dumps(evidence_ids)
        identity_key = finding_identity_key(
            asset_id, kind, event.get("identity")
        )
        rule_version = str(classification["rule_version"])

        existing = c.execute(
            """SELECT id,state,obs_ids,severity,text,rule_version,
                      occurrence_count,first_seen,classification,proof_class,
                      is_hypothesis
               FROM finding WHERE asset_id=? AND identity_key=?
               LIMIT 1""",
            (asset_id, identity_key),
        ).fetchone()

        # Adopt one compatible legacy row instead of creating a second active
        # finding. Other historical duplicate rows remain untouched.
        if existing is None and event.get("identity") is None:
            legacy = c.execute(
                """SELECT id FROM finding
                   WHERE asset_id=? AND COALESCE(kind,type,'legacy')=?
                     AND identity_key IS NULL
                   ORDER BY CASE state
                       WHEN 'open' THEN 0
                       WHEN 'resolved' THEN 1
                       WHEN 'baseline' THEN 2
                       WHEN 'accepted' THEN 3
                       WHEN 'false_positive' THEN 4
                       ELSE 5 END,
                       COALESCE(created,0) DESC,id DESC
                   LIMIT 1""",
                (asset_id, kind),
            ).fetchone()
            if legacy is not None:
                c.execute(
                    "UPDATE finding SET identity_key=? WHERE id=? AND identity_key IS NULL",
                    (identity_key, legacy["id"]),
                )
                existing = c.execute(
                    """SELECT id,state,obs_ids,severity,text,rule_version,
                              occurrence_count,first_seen,classification,proof_class,
                              is_hypothesis
                       FROM finding WHERE id=?""",
                    (legacy["id"],),
                ).fetchone()

        now_at = time.time()
        if existing is None:
            cursor = c.execute(
                """INSERT INTO finding(
                       asset_id,kind,type,severity,state,obs_ids,created,text,
                       identity_key,rule_version,occurrence_count,first_seen,last_seen,
                       classification,proof_class,is_hypothesis
                   ) VALUES(?,?,?,?,?,?,?,?,?,?,1,?,?,?,?,?)""",
                (
                    asset_id, kind, kind, event["severity"], "open",
                    evidence_json, now_at, event["text"], identity_key,
                    rule_version, now_at, now_at,
                    classification["classification"], classification["proof_class"],
                    int(classification["is_hypothesis"]),
                ),
            )
            persisted.append({
                **event,
                **classification,
                "kind": kind,
                "obs": evidence_ids,
                "finding_id": int(cursor.lastrowid),
                "reopened": False,
                "occurrence_count": 1,
            })
            continue

        current_state = str(existing["state"] or "open")
        if current_state in {"accepted", "false_positive"}:
            # These are explicit operator suppressions. A source poll alone
            # must not override the operator's decision.
            continue

        try:
            current_evidence = sorted({
                int(value) for value in json.loads(existing["obs_ids"] or "[]")
                if isinstance(value, int) and not isinstance(value, bool)
            })
        except (TypeError, ValueError, json.JSONDecodeError):
            current_evidence = []

        same_evidence = current_evidence == evidence_ids
        metadata_changed = (
            existing["severity"] != event["severity"]
            or existing["text"] != event["text"]
            or (existing["rule_version"] or DEFAULT_RULE_VERSION) != rule_version
            or (existing["classification"] or "unclassified")
                != classification["classification"]
            or (existing["proof_class"] or "unclassified")
                != classification["proof_class"]
            or bool(existing["is_hypothesis"]) != bool(classification["is_hypothesis"])
        )
        if same_evidence:
            # Repeated polling of the same observation IDs is not a new
            # occurrence. Re-evaluation metadata is still audited in place.
            if not metadata_changed:
                continue
            c.execute(
                """UPDATE finding
                   SET severity=?,text=?,description=?,rule_version=?,
                       classification=?,proof_class=?,is_hypothesis=?
                   WHERE id=?""",
                (
                    event["severity"], event["text"], event["text"],
                    rule_version, classification["classification"],
                    classification["proof_class"], int(classification["is_hypothesis"]),
                    existing["id"],
                ),
            )
            persisted.append({
                **event,
                **classification,
                "kind": kind,
                "obs": evidence_ids,
                "finding_id": int(existing["id"]),
                "reopened": False,
                "occurrence_count": int(existing["occurrence_count"] or 1),
                "metadata_updated": True,
            })
            continue
        # NO_SPF/NO_DMARC recurrence requires a fresh, complete per-policy
        # resolver evaluation and a registered source-evaluation proof. Do not
        # reopen an automatically resolved row from diff evidence alone.
        if current_state == "resolved" and kind in {"NO_SPF", "NO_DMARC"}:
            continue
        reopening = current_state in {"resolved", "baseline"}

        next_state = "open" if reopening else current_state
        occurrence_count = int(existing["occurrence_count"] or 1)
        if reopening:
            occurrence_count += 1
        c.execute(
            """UPDATE finding
               SET state=?,severity=?,obs_ids=?,text=?,description=?,
                   rule_version=?,occurrence_count=?,last_seen=?,
                   classification=?,proof_class=?,is_hypothesis=?,
                   resolution_source_evaluation_id=NULL,resolution_proof=NULL
               WHERE id=?""",
            (
                next_state, event["severity"], evidence_json,
                event["text"], event["text"], rule_version,
                occurrence_count, now_at,
                classification["classification"], classification["proof_class"],
                int(classification["is_hypothesis"]), existing["id"],
            ),
        )
        persisted.append({
            **event,
            **classification,
            "kind": kind,
            "obs": evidence_ids,
            "finding_id": int(existing["id"]),
            "reopened": reopening,
            "occurrence_count": occurrence_count,
        })
    # Reassess changed findings; unchanged evidence does not create another snapshot.
    from .risk_engine import assess_finding
    for item in persisted:
        finding_id = item.get('finding_id')
        if finding_id:
            assessment = assess_finding(c, int(finding_id))
            if assessment:
                item['risk_score'] = assessment.get('score')
                item['risk_level'] = assessment.get('level')
    return persisted

def visible(c, events):
    """Hide duplicate evidence and operator-suppressed findings by stable identity."""
    output = []
    for event in events:
        asset_id = int(event["asset_id"])
        kind = str(event.get("kind") or "legacy").strip().upper()
        identity_key = finding_identity_key(
            asset_id, kind, event.get("identity")
        )
        current = c.execute(
            """SELECT id,state,obs_ids,severity,text,rule_version FROM finding
               WHERE asset_id=? AND identity_key=? LIMIT 1""",
            (asset_id, identity_key),
        ).fetchone()
        if current is None and event.get("identity") is None:
            current = c.execute(
                """SELECT id,state,obs_ids,severity,text,rule_version FROM finding
                   WHERE asset_id=? AND COALESCE(kind,type,'legacy')=?
                     AND identity_key IS NULL
                   ORDER BY CASE state
                       WHEN 'open' THEN 0
                       WHEN 'resolved' THEN 1
                       WHEN 'baseline' THEN 2
                       WHEN 'accepted' THEN 3
                       WHEN 'false_positive' THEN 4
                       ELSE 5 END,
                       COALESCE(created,0) DESC,id DESC
                   LIMIT 1""",
                (asset_id, kind),
            ).fetchone()
        if current is None:
            output.append(event)
            continue
        state = str(current["state"] or "open")
        if state in {"accepted", "false_positive"}:
            continue
        try:
            existing_ids = sorted({
                int(value) for value in json.loads(current["obs_ids"] or "[]")
                if isinstance(value, int) and not isinstance(value, bool)
            })
        except (TypeError, ValueError, json.JSONDecodeError):
            existing_ids = []
        incoming_ids = sorted({
            int(value) for value in (event.get("obs") or [])
                if isinstance(value, int) and not isinstance(value, bool)
        })
        if existing_ids == incoming_ids:
            same_metadata = (
                current["severity"] == event.get("severity")
                and current["text"] == event.get("text")
                and (current["rule_version"] or DEFAULT_RULE_VERSION)
                    == str(event.get("rule_version") or DEFAULT_RULE_VERSION)
            )
            if same_metadata:
                continue
        output.append(event)
    return output

WEIGHT = {"critical": 40, "high": 20, "medium": 8, "low": 3, "info": 0}

def risk(c, org_id):
    """Aggregate open-finding risk by asset; scope labels never affect inclusion or score."""
    rows = c.execute(
        "SELECT a.value,f.severity FROM finding f JOIN asset a ON a.id=f.asset_id "
        "WHERE a.org_id=? AND f.state='open'",
        (org_id,),
    ).fetchall()
    per = {}
    for row in rows:
        severity = row["severity"] if row["severity"] in WEIGHT else "info"
        per[row["value"]] = min(100, per.get(row["value"], 0) + WEIGHT[severity])
    top = sorted(per.items(), key=lambda item: (-item[1], item[0]))
    return min(100, sum(score for _, score in top[:5])), top

ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
