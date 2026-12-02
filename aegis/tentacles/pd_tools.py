"""Опциональные адаптеры ProjectDiscovery / Amass. Без бинарника — деградация, не падение."""
from __future__ import annotations
import ipaddress
import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from .. import store


def _run_json_lines(cmd, timeout=120):
    if not shutil.which(cmd[0]):
        raise FileNotFoundError(cmd[0])
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if p.returncode not in (0, 1):
        raise RuntimeError((p.stderr or p.stdout or f"exit {p.returncode}")[:300])
    out = []
    for line in (p.stdout or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            out.append({"host": line})
    return out


def available(name: str) -> bool:
    return bool(shutil.which(name))


def enrich_subfinder(c, org_id, org_name, limit=300):
    """Пассивный subfinder по seed-доменам. Возвращает число новых активов."""
    if not available("subfinder"):
        raise FileNotFoundError("subfinder")
    seeds = c.execute(
        "SELECT value FROM seed WHERE org_id=? AND kind='domain'", (org_id,)
    ).fetchall()
    new_total = 0
    for s in seeds:
        domain = s["value"].lower()
        try:
            rows = _run_json_lines(
                ["subfinder", "-d", domain, "-silent", "-json", "-timeout", "30"],
                timeout=90,
            )
        except Exception:
            # fallback: plain lines
            p = subprocess.run(
                ["subfinder", "-d", domain, "-silent", "-timeout", "30"],
                capture_output=True,
                text=True,
                timeout=90,
            )
            rows = [{"host": l.strip()} for l in p.stdout.splitlines() if l.strip()]
        seed_asset = c.execute(
            "SELECT id FROM asset WHERE org_id=? AND kind='domain' AND value=?",
            (org_id, domain),
        ).fetchone()
        for i, row in enumerate(rows[:limit]):
            host = (row.get("host") or row.get("fqdn") or "").lower().rstrip(".")
            if not host or not (host == domain or host.endswith("." + domain)):
                continue
            aid, is_new = store.upsert_asset(c, org_id, "domain", host, existence=0.75, attribution=0.55)
            new_total += int(is_new)
            store.observe(c, aid, "subfinder", "discovered", True)
            if seed_asset and aid != seed_asset["id"]:
                store.edge(c, seed_asset["id"], aid, "has_subdomain")
    return new_total


def enrich_assetfinder(c, org_id, limit=500, timeout=60):
    """Run the keyless Assetfinder passive enumerator for organization seeds.

    Imports only names beneath each explicit domain seed. No port probes,
    HTTP crawling, wordlist brute force, or active scanning is performed.
    """
    if not available("assetfinder"):
        raise FileNotFoundError("assetfinder")
    seeds = c.execute(
        "SELECT value FROM seed WHERE org_id=? AND kind='domain' ORDER BY id",
        (org_id,),
    ).fetchall()
    remaining = max(0, min(int(limit), 5000))
    new_total = 0
    source_errors = []
    for seed in seeds:
        if remaining <= 0:
            break
        domain = str(seed["value"] or "").strip().lower().rstrip(".")
        if not domain:
            continue
        seed_asset = c.execute(
            "SELECT id FROM asset WHERE org_id=? AND kind='domain' AND value=?",
            (org_id, domain),
        ).fetchone()
        if seed_asset is None:
            seed_id, _ = store.upsert_asset(
                c, org_id, "domain", domain, existence=1.0,
                attribution=1.0, scope="CANDIDATE",
            )
            seed_asset = {"id": seed_id}
        try:
            process = subprocess.run(
                ["assetfinder", "--subs-only", domain],
                capture_output=True, text=True,
                timeout=max(5, min(int(timeout), 120)),
                check=False,
            )
            if process.returncode not in (0, 1):
                raise RuntimeError(
                    (process.stderr or process.stdout or f"exit {process.returncode}")[:300]
                )
            output = process.stdout or ""
            if len(output.encode("utf-8", errors="replace")) > 2 * 1024 * 1024:
                raise ValueError("Assetfinder output exceeds 2 MiB")
            for line in output.splitlines():
                if remaining <= 0:
                    break
                host = _normalize_amass_name(line, domain)
                if not host:
                    continue
                asset_id, created = store.upsert_asset(
                    c, org_id, "domain", host,
                    existence=0.75, attribution=0.55, scope="CANDIDATE",
                )
                new_total += int(created)
                store.observe(
                    c, asset_id, "assetfinder", "discovered",
                    {"seed": domain, "method": "passive"},
                )
                if asset_id != seed_asset["id"]:
                    observation = c.execute(
                        """SELECT id FROM observation
                           WHERE asset_id=? AND source='assetfinder' AND key='discovered'
                           ORDER BY id DESC LIMIT 1""",
                        (asset_id,),
                    ).fetchone()
                    store.edge(
                        c, seed_asset["id"], asset_id, "has_subdomain",
                        confidence=0.7,
                        obs_ids=[int(observation["id"])] if observation else [],
                    )
                remaining -= 1
        except Exception as exc:
            source_errors.append({
                "source": "assetfinder", "error": type(exc).__name__,
                "message": str(exc)[:240], "asset": domain,
            })
    c.commit()
    return {"assets_new": new_total, "source_errors": source_errors}


def _amass_records(payload: str):
    """Read Amass JSON-lines or JSON-array output."""
    text = (payload or "").strip()
    if not text:
        return []
    try:
        decoded = json.loads(text)
        if isinstance(decoded, list):
            return [item for item in decoded if isinstance(item, dict)]
        if isinstance(decoded, dict):
            return [decoded]
    except json.JSONDecodeError:
        pass
    records = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict):
            records.append(item)
    return records


def _normalize_amass_name(value, root):
    raw = str(value or "").strip().lower().rstrip(".")
    if not raw or len(raw) > 253 or any(ch in raw for ch in ("/", chr(92), ":", "@")):
        return None
    try:
        ipaddress.ip_address(raw)
        return None
    except ValueError:
        pass
    try:
        host = raw.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    labels = host.split(".")
    if any(
        not label or len(label) > 63
        or not label[0].isalnum() or not label[-1].isalnum()
        or any(not (char.isalnum() or char == "-") for char in label)
        for label in labels
    ):
        return None
    if host != root and not host.endswith("." + root):
        return None
    return host


def enrich_amass(c, org_id, org_name=None, limit=300, timeout=135):
    """Run opt-in, passive Amass enumeration for each organization seed.

    Amass writes JSON to a temporary file; only names within the supplied root
    domain are imported. No brute-force or active enumeration flags are used.
    Per-seed failures are returned without discarding successful discoveries.
    """
    if not available("amass"):
        raise FileNotFoundError("amass")
    seeds = c.execute(
        "SELECT value FROM seed WHERE org_id=? AND kind='domain' ORDER BY id",
        (org_id,),
    ).fetchall()
    new_total = 0
    source_errors = []
    remaining = max(0, min(int(limit), 5000))

    for seed in seeds:
        if remaining <= 0:
            break
        domain = str(seed["value"]).strip().lower().rstrip(".")
        if not domain:
            continue
        seed_asset = c.execute(
            "SELECT id FROM asset WHERE org_id=? AND kind='domain' AND value=?",
            (org_id, domain),
        ).fetchone()
        if seed_asset is None:
            seed_asset_id, _ = store.upsert_asset(
                c, org_id, "domain", domain, existence=1.0,
                attribution=1.0, scope="CANDIDATE",
            )
            seed_asset = {"id": seed_asset_id}
        try:
            with tempfile.TemporaryDirectory(prefix="aegis-amass-") as tmp:
                output_path = Path(tmp) / "amass.json"
                command = [
                    "amass", "enum", "--passive", "-d", domain,
                    "-json", str(output_path), "-timeout", "2",
                ]
                process = subprocess.run(
                    command,
                    capture_output=True,
                    text=True,
                    timeout=max(30, min(int(timeout), 180)),
                    check=False,
                )
                if process.returncode != 0:
                    detail = (process.stderr or process.stdout or f"exit {process.returncode}").strip()
                    raise RuntimeError(detail[:300])
                if output_path.exists():
                    if output_path.stat().st_size > 10 * 1024 * 1024:
                        raise ValueError("Amass JSON output exceeds 10 MiB")
                    payload = output_path.read_text(encoding="utf-8", errors="replace")
                else:
                    payload = process.stdout or ""
                rows = _amass_records(payload)

            for row in rows:
                if remaining <= 0:
                    break
                discovered = _normalize_amass_name(
                    row.get("name") or row.get("hostname") or row.get("fqdn"),
                    domain,
                )
                if not discovered:
                    continue
                asset_id, created = store.upsert_asset(
                    c, org_id, "domain", discovered,
                    existence=0.8, attribution=0.6,
                    scope="CANDIDATE",
                )
                new_total += int(created)
                remaining -= 1
                store.observe(
                    c, asset_id, "amass", "discovered",
                    {"seed": domain, "source": row.get("sources") or []},
                )
                if seed_asset and asset_id != seed_asset["id"]:
                    observation = c.execute(
                        """SELECT id FROM observation
                           WHERE asset_id=? AND source='amass' AND key='discovered'
                           ORDER BY id DESC LIMIT 1""",
                        (asset_id,),
                    ).fetchone()
                    store.edge(
                        c, seed_asset["id"], asset_id, "has_subdomain",
                        confidence=0.8,
                        obs_ids=[observation["id"]] if observation else [],
                    )
        except Exception as exc:
            source_errors.append({
                "source": "amass",
                "error": type(exc).__name__,
                "message": str(exc)[:240],
                "asset": domain,
            })
    c.commit()
    return {"assets_new": new_total, "source_errors": source_errors}


def probe_httpx(hosts, timeout=60):
    """Run active httpx probes for the supplied hosts."""
    hosts = [str(host) for host in (hosts or [])]
    if not hosts:
        return []
    if not available("httpx"):
        raise FileNotFoundError("httpx")
    # stdin list, JSON output
    p = subprocess.run(
        ["httpx", "-silent", "-json", "-timeout", "5", "-retries", "1"],
        input="\n".join(hosts),
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    out = []
    for line in (p.stdout or "").splitlines():
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return out
