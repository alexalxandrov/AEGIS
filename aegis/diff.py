"""Diff по истории наблюдений: что появилось/изменилось с момента since. Правила -> findings."""
import json, time
from datetime import datetime, timezone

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
    for r in c.execute(
        """SELECT a.id,a.value,o.id observation_id,o.value v
           FROM asset a JOIN observation o ON o.asset_id=a.id
           WHERE a.org_id=? AND a.kind='service'
             AND o.source='service_tcp' AND o.key='connectivity'
             AND o.id=(SELECT MAX(id) FROM observation
                       WHERE asset_id=a.id AND source='service_tcp' AND key='connectivity')""",
        (org_id,),
    ):
        status = _j(r["v"])
        if isinstance(status, dict) and status.get("reachable") is False:
            out.append({
                "asset_id": r["id"], "kind": "SERVICE_UNREACHABLE", "severity": "medium",
                "text": f"service {r['value']}: TCP endpoint is not reachable",
                "obs": [r["observation_id"]],
            })
    for r in c.execute(
        """SELECT a.id,a.value,o.id observation_id,o.value v
           FROM asset a JOIN observation o ON o.asset_id=a.id
           WHERE a.org_id=? AND a.kind='certificate_sha1'
             AND o.source='certificate' AND o.key='expiry_status'
             AND o.id=(SELECT MAX(id) FROM observation
                       WHERE asset_id=a.id AND source='certificate' AND key='expiry_status')""",
        (org_id,),
    ):
        status = _j(r["v"])
        if not isinstance(status, dict):
            continue
        bucket = str(status.get("expiry_bucket") or "")
        if status.get("expired"):
            out.append({
                "asset_id": r["id"], "kind": "CERT_EXPIRING", "severity": "critical",
                "text": f"certificate {r['value']}: сертификат уже истёк",
                "obs": [r["observation_id"]],
            })
        elif bucket in {"0-7", "8-30"}:
            out.append({
                "asset_id": r["id"], "kind": "CERT_EXPIRING",
                "severity": "high" if bucket == "0-7" else "medium",
                "text": f"certificate {r['value']}: срок действия истекает в течение {bucket} дней",
                "obs": [r["observation_id"]],
            })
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
        r = classify({"value": o["aval"]}, o["key"], _j(prev["value"]) if prev else None, _j(o["value"]))
        if r: ev.append({"asset_id": o["asset_id"], "kind": r[0], "severity": r[1], "text": r[2], "obs": [o["id"]]})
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
    """Persist evidence-backed findings only; uncorroborated events stay in the change feed."""
    new = []
    for e in events:
        asset_id = int(e["asset_id"])
        evidence_ids = []
        for candidate in e.get("obs") or []:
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
            # For example, NEW_ASSET is a change event, not a security finding.
            continue
        evidence_ids.sort()
        key = json.dumps(evidence_ids)
        if c.execute("SELECT 1 FROM finding WHERE asset_id=? AND kind=? AND obs_ids=?", (asset_id, e["kind"], key)).fetchone():
            continue
        c.execute(
            "INSERT INTO finding(asset_id,kind,severity,state,obs_ids,created,text) VALUES(?,?,?,?,?,?,?)",
            (asset_id, e["kind"], e["severity"], "open", key, time.time(), e["text"]),
        )
        new.append({**e, "obs": evidence_ids})
    return new

def visible(c, events):
    """Скрывает события, уже принятые (accepted) или попавшие в baseline."""
    return [e for e in events if not c.execute("SELECT 1 FROM finding WHERE asset_id=? AND kind=? AND obs_ids=? AND state IN ('baseline','accepted')",
            (e["asset_id"], e["kind"], json.dumps(e["obs"]))).fetchone()]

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
