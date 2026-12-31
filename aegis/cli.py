import argparse, ipaddress, json, sys, urllib.request, socket
# Keep optional runtime dependencies lazy.
from . import config, db, scope, __version__, ai_analyst, ai_advanced, runner


def _org_id(connection, name):
    row = connection.execute(
        "SELECT id FROM organization WHERE name=?", (name,)
    ).fetchone()
    if not row:
        raise SystemExit(f"organization not found: {name}")
    return int(row["id"])


def cmd_doctor(a):
    from . import doctor
    result = doctor.run_doctor(
        check_network=bool(a.network),
        check_ollama=bool(a.ollama),
    )
    if a.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        for item in result["checks"]:
            label = {
                "ok": "ok", "warning": "warning", "fail": "FAIL", "skipped": "skip"
            }.get(item["status"], item["status"])
            print(f"[{label}] {item['name']}: {item['detail']}")
        summary = result["summary"]
        print(
            f"Summary: {summary['passed']} passed, {summary['warnings']} warning(s), "
            f"{summary['failed']} failed, {summary['skipped']} skipped"
        )
    if not result["ok"]:
        raise SystemExit(1)


def cmd_backup(a):
    from . import backup
    result = backup.backup_database(config.DB_PATH, a.output)
    print(json.dumps(result, ensure_ascii=False, indent=2))


def cmd_restore(a):
    from . import backup
    result = backup.restore_database(a.backup, a.to)
    print(json.dumps(result, ensure_ascii=False, indent=2))


def cmd_init(a):
    connection = db.connect()
    connection.close()
    print("БД готова:", config.DB_PATH)


def cmd_org(a):
    connection = db.connect()
    try:
        connection.execute(
            "INSERT OR IGNORE INTO organization(name,created) VALUES(?,?)",
            (a.name.strip(), __import__("time").time()),
        )
        connection.commit()
        print("ok")
    finally:
        connection.close()


def cmd_seed(a):
    connection = db.connect()
    try:
        org_id = _org_id(connection, a.org)
        kind = a.kind.lower()
        if kind == "package":
            value = a.value.strip()
            try:
                from .tentacles.osv import parse_purl
                parse_purl(value)
            except ValueError as exc:
                raise SystemExit(f"invalid package PURL: {exc}")
        else:
            value = a.value.strip().lower().rstrip(".")
        if not value:
            raise SystemExit("seed cannot be empty")
        asset_id, _ = db.insert_asset(connection, org_id, kind, value, scope.CANDIDATE)
        verified = False
        if a.verified:
            scope.set_scope(
                connection, asset_id, scope.VERIFIED, ai_decision="neural_cli", method="cli_verified",
            )
            verified = True
        connection.execute(
            """INSERT INTO seed(org_id,kind,value,verified,created) VALUES(?,?,?,?,?)
               ON CONFLICT(org_id,kind,value) DO UPDATE SET verified=excluded.verified""",
            (org_id, kind, value, int(verified), __import__("time").time()),
        )
        connection.commit()
        print(json.dumps({
            "seed_ok": True, "asset_id": asset_id,
            "scope": scope.VERIFIED if verified else scope.CANDIDATE,
        }, ensure_ascii=False))
    finally:
        connection.close()




def cmd_ct(a):
    """Search locally mirrored Certificate Transparency names."""
    from .tentacles import ct_mirror
    result = ct_mirror.names_for_domain(a.domain)
    print(json.dumps(result, ensure_ascii=False, indent=2))




def cmd_sbom_import(a):
    from . import sbom
    connection = db.connect()
    try:
        org_id = _org_id(connection, a.org)
        result = sbom.import_file(connection, org_id, a.path)
        print(json.dumps(result, ensure_ascii=False, indent=2))
    finally:
        connection.close()


def cmd_sbom_scan(a):
    from . import sbom
    connection = db.connect()
    try:
        org_id = _org_id(connection, a.org)
        result = sbom.scan_local_directory(
            connection, org_id, a.path, timeout=a.timeout
        )
        print(json.dumps(result, ensure_ascii=False, indent=2))
    finally:
        connection.close()


def cmd_tools(a):
    from .tentacles.tool_catalog import inventory
    rows = inventory()
    if a.json:
        print(json.dumps(rows, ensure_ascii=False, indent=2))
        return
    for row in rows:
        state = "installed" if row["installed"] else "missing"
        print(f"{state:9} {row['mode']:8} {row['binary']:<16} {row['purpose']}")
        print(f"          {row['auth']}")


def _is_loopback_bind_host(host: str) -> bool:
    value = str(host or "").strip().casefold()
    if value == "localhost":
        return True
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    try:
        return ipaddress.ip_address(value).is_loopback
    except ValueError:
        return False


def cmd_serve(a):
    try:
        import uvicorn
    except ImportError:
        raise SystemExit("uvicorn is required; install requirements.txt")
    from .api.app import app
    from . import jobs, sources
    connection = db.connect()
    try:
        jobs.mark_stale_on_boot(connection)
        sources.ensure_registry(connection)
        connection.commit()
    finally:
        connection.close()
    host = a.host or config.BIND_HOST
    port = a.port or config.BIND_PORT
    if not _is_loopback_bind_host(host):
        if not bool(getattr(a, "allow_remote_bind", False)):
            raise SystemExit(
                "Refusing non-loopback API bind: AEGIS has no built-in user authentication. "
                "Use loopback, or explicitly pass --allow-remote-bind only behind a trusted "
                "private network/tunnel, host firewall and external authentication boundary."
            )
        print(
            "SECURITY WARNING: AEGIS API has no built-in authentication. "
            "Do not expose this bind to the public Internet; use a trusted private "
            "network/tunnel, firewall and external authentication boundary."
        )
    print(f"AEGIS API: http://{host}:{port}")
    print(f"API docs: http://{host}:{port}/api/docs")
    uvicorn.run(app, host=host, port=port, log_level="info")


def cmd_probe(a):
    connection = db.connect()
    try:
        row = connection.execute(
            "SELECT id,kind,value,scope FROM asset WHERE id=?", (a.asset_id,)
        ).fetchone()
        if row is None:
            raise SystemExit(f"asset not found: {a.asset_id}")
        print(json.dumps({
            "asset_id": row["id"],
            "kind": row["kind"],
            "value": row["value"],
            "scope": row["scope"],
            "scope_enforcement": "active requires VERIFIED; OUT_OF_SCOPE blocks all collection",
        }, ensure_ascii=False))
    finally:
        connection.close()


def cmd_check(a):
    print(f"AEGIS {__version__}")
    try:
        connection = db.connect()
        connection.close()
        print("[ok] SQLite")
    except Exception as exc:
        print("[!!] SQLite:", type(exc).__name__)

    try:
        response = urllib.request.urlopen(config.OLLAMA_URL + "/api/tags", timeout=3)
        names = [model["name"] for model in json.load(response).get("models", [])]
        print("[ok] Ollama, models:", ", ".join(names) or "none (ollama pull ...)")
    except Exception as exc:
        print("[--] Ollama unavailable:", type(exc).__name__)

    from . import sources
    connection = db.connect()
    try:
        sources.ensure_registry(connection)
        for source in sources.REGISTRY:
            name = str(source.get("name") or "unknown")
            try:
                ok, note = sources.check_source(source, timeout=config.HTTP_TIMEOUT)
            except Exception as exc:
                ok, note = False, f"{type(exc).__name__}: {str(exc)[:180]}"
            checked = __import__("time").time()
            connection.execute(
                """INSERT INTO source_health(source,ok,checked,note) VALUES(?,?,?,?)
                   ON CONFLICT(source) DO UPDATE SET ok=excluded.ok,
                   checked=excluded.checked,note=excluded.note""",
                (name, int(bool(ok)), checked, str(note)[:500]),
            )
            print(f"[{'ok' if ok else '--'}] {name}: {note}")
        connection.commit()
    finally:
        connection.close()


def cmd_run(a):
    if a.brute and not a.active:
        raise SystemExit("--brute requires explicit --active")
    connection = db.connect()
    try:
        result = runner.run_org(
            connection, a.org, limit=a.limit,
            brute=a.brute, wb=False, allow_active=a.active,
            real_sources=True,
        )
        connection.commit()
        print(json.dumps(result, ensure_ascii=False))
    finally:
        connection.close()


def cmd_assets(a):
    connection = db.connect()
    try:
        for row in connection.execute(
            """SELECT id,kind,value,scope,existence_conf e,attribution_conf a
               FROM asset ORDER BY kind,value"""
        ):
            print(f"{row['id']:>4} {row['kind']:<7} {row['scope']:<11} "
                  f"e={row['e']:.1f} a={row['a']:.1f}  {row['value']}")
    finally:
        connection.close()


def cmd_scope(a):
    connection = db.connect()
    try:
        scope.set_scope(
            connection, a.asset_id, a.state, ai_decision="neural_cli", method="cli_manual", note=a.note,
        )
        connection.commit()
        print("ok")
    finally:
        connection.close()


def cmd_dns(a):
    from .tentacles import dns
    for record_type in ("A", "AAAA", "NS", "MX"):
        result = dns.resolve(a.name, record_type)
        print(
            record_type, result["values"],
            "согласны" if result["agree"] else "РАСХОЖДЕНИЕ",
            result["per_resolver"],
        )


def cmd_diff(a):
    import time
    from . import diff
    connection = db.connect()
    try:
        org_id = _org_id(connection, a.org)
        events = diff.compute(connection, org_id, time.time() - a.hours * 3600)
        new = diff.save(connection, events)
        connection.commit()
        visible = diff.visible(connection, events)
        print(f"событий: {len(visible)}, новых findings: {len(new)}")
        for event in sorted(visible, key=lambda item: diff.ORDER[item["severity"]]):
            print(f"[{event['severity']:<8}] {event['kind']:<16} {event['text']}")
    finally:
        connection.close()


def cmd_findings(a):
    connection = db.connect()
    try:
        query = (
            "SELECT f.id,f.severity,f.kind,f.state,f.text,a.value "
            "FROM finding f JOIN asset a ON a.id=f.asset_id "
            + ("" if a.all else "WHERE f.state='open' ")
            + "ORDER BY f.id DESC LIMIT 100"
        )
        for row in connection.execute(query):
            print(f"#{row['id']} {row['severity']:<8} {row['kind']:<18} "
                  f"{row['state']:<8} {row['text'] or row['value']}")
    finally:
        connection.close()


def cmd_web(a):
    connection = db.connect()
    try:
        result = runner.probe_org(
            connection, a.org, real_sources=True, enabled_sources={"http_tls"}
        )
        connection.commit()
        print(json.dumps(result, ensure_ascii=False))
    finally:
        connection.close()


def cmd_digest(a):
    from . import digest
    connection = db.connect()
    try:
        org_id = _org_id(connection, a.org)
        result = digest.make(
            connection, org_id, a.hours, use_llm=not a.no_llm
        )
        print(result)
    finally:
        connection.close()


def do_scan(org, hours=48, use_llm=True, limit=300, brute=False, active=False):
    import time
    import datetime
    from . import diff, digest
    connection = db.connect()
    try:
        if brute and not active:
            raise ValueError("DNS brute force requires explicit --active")
        result = runner.run_org(
            connection, org, limit=limit, brute=brute,
            allow_active=active, wb=True, real_sources=True,
        )
        # Active mode is an explicit operator choice. The runner independently
        # rechecks VERIFIED scope and exclusions for every active target.
        if active:
            result["active"] = runner.probe_org(
                connection, org, enabled_sources={"http_tls", "network_scan"}
            )
        org_id = _org_id(connection, org)
        new = diff.save(
            connection, diff.compute(connection, org_id, time.time() - hours * 3600)
        )
        connection.commit()
        print(f"[scan] новых findings: {len(new)}")
        markdown = digest.make(connection, org_id, hours, use_llm=use_llm)
        config.DATA_DIR.mkdir(parents=True, exist_ok=True)
        report = config.DATA_DIR / f"digest_{org}_{datetime.date.today()}.md"
        report.write_text(markdown, encoding="utf-8")
        print("[scan] дайджест:", report)
        return result
    finally:
        connection.close()


def cmd_scan(a):
    do_scan(a.org, a.hours, not a.no_llm, a.limit, a.brute, a.active)


def cmd_watch(a):
    import time
    print(f"[watch] каждые {a.every} ч; Ctrl-C — стоп")
    while True:
        try:
            do_scan(a.org, max(a.every * 2, 24), not a.no_llm)
        except Exception as exc:
            print("[watch] сбой итерации:", type(exc).__name__, exc)
        try:
            time.sleep(a.every * 3600)
        except KeyboardInterrupt:
            print("\n[watch] стоп")
            return


def cmd_orchestrate(a):
    from .orchestrator import Orchestrator
    orchestrator = Orchestrator()
    orchestrator.load_plan(a.plan)
    orchestrator.register(
        "run_org",
        lambda **kw: runner.run_org(
            db.connect(), kw["org"], limit=kw.get("limit"),
            brute=kw.get("brute", False), allow_active=kw.get("active", False),
            real_sources=True,
        ),
    )
    orchestrator.register(
        "probe_org",
        lambda **kw: runner.probe_org(
            db.connect(), kw["org"], enabled_sources={"http_tls"}
        ),
    )
    orchestrator.run()


def cmd_baseline(a):
    from . import diff
    connection = db.connect()
    try:
        org_id = _org_id(connection, a.org)
        diff.save(connection, diff.compute(connection, org_id, 0))
        count = connection.execute(
            """UPDATE finding SET state='baseline' WHERE state='open'
               AND asset_id IN (SELECT id FROM asset WHERE org_id=?)""",
            (org_id,),
        ).rowcount
        connection.commit()
        print(f"baseline зафиксирован: {count} findings; дальше показываются только изменения")
    finally:
        connection.close()


def cmd_accept(a):
    connection = db.connect()
    try:
        count = connection.execute(
            "UPDATE finding SET state='accepted',note=? WHERE id=?",
            (a.note, a.id),
        ).rowcount
        connection.commit()
        print("принято" if count else "нет такого id")
    finally:
        connection.close()


def cmd_risk(a):
    from . import diff
    connection = db.connect()
    try:
        org_id = _org_id(connection, a.org)
        total, top = diff.risk(connection, org_id)
        print(f"Риск организации: {total}/100")
        for value, score in top[:10]:
            print(f"  {score:>3}  {value}")
    finally:
        connection.close()


def cmd_ai(a):
    connection = db.connect()
    try:
        row = connection.execute(
            "SELECT id FROM organization WHERE name=? OR CAST(id AS TEXT)=?",
            (a.org, a.org),
        ).fetchone()
        if not row:
            raise SystemExit("Org not found")
        if a.advanced:
            result = ai_advanced.ask_with_cache(connection, row["id"], a.question)
        else:
            result = ai_analyst.ask(connection, row["id"], a.question)
        print(json.dumps(result, indent=2, ensure_ascii=False))
    finally:
        connection.close()


def main():
    parser = argparse.ArgumentParser("aegis")
    subparsers = parser.add_subparsers(dest="cmd", required=True)

    subparsers.add_parser("init").set_defaults(f=cmd_init)
    subparsers.add_parser("check").set_defaults(f=cmd_check)

    command = subparsers.add_parser(
        "doctor", help="Read-only local diagnostics; external checks are opt-in"
    )
    command.add_argument("--network", action="store_true", help="probe configured public sources")
    command.add_argument("--ollama", action="store_true", help="probe configured Ollama endpoint")
    command.add_argument("--json", action="store_true")
    command.set_defaults(f=cmd_doctor)

    command = subparsers.add_parser(
        "backup", help="Create and verify a consistent SQLite backup"
    )
    command.add_argument("--output", required=True, help="new backup destination path")
    command.set_defaults(f=cmd_backup)

    command = subparsers.add_parser(
        "restore", help="Restore a SQLite backup to a new, non-existing path"
    )
    command.add_argument("backup", help="source backup file")
    command.add_argument("--to", required=True, help="new destination database path")
    command.set_defaults(f=cmd_restore)

    command = subparsers.add_parser("org")
    command.add_argument("name")
    command.set_defaults(f=cmd_org)

    command = subparsers.add_parser("seed")
    command.add_argument("org")
    command.add_argument("kind", choices=["domain", "ip", "asn", "cidr", "package"])
    command.add_argument("value")
    command.add_argument("--verified", action="store_true")
    command.set_defaults(f=cmd_seed)

    command = subparsers.add_parser("ct", help="Search the local Certificate Transparency mirror")
    command.add_argument("domain", help="Root domain, e.g. example.com")
    command.set_defaults(f=cmd_ct)

    command = subparsers.add_parser("sbom")
    sbom_subparsers = command.add_subparsers(dest="sbom_command", required=True)
    sbom_import = sbom_subparsers.add_parser("import")
    sbom_import.add_argument("org")
    sbom_import.add_argument("path")
    sbom_import.set_defaults(f=cmd_sbom_import)
    sbom_scan = sbom_subparsers.add_parser("scan")
    sbom_scan.add_argument("org")
    sbom_scan.add_argument("path")
    sbom_scan.add_argument("--timeout", type=int, default=300)
    sbom_scan.set_defaults(f=cmd_sbom_scan)

    command = subparsers.add_parser("tools")
    command.add_argument("--json", action="store_true")
    command.set_defaults(f=cmd_tools)

    command = subparsers.add_parser("probe")
    command.add_argument("asset_id", type=int)
    command.set_defaults(f=cmd_probe)

    command = subparsers.add_parser("run")
    command.add_argument("org")
    command.add_argument("--limit", type=int, default=300)
    command.add_argument("--brute", action="store_true")
    command.add_argument("--active", action="store_true")
    command.set_defaults(f=cmd_run)

    subparsers.add_parser("assets").set_defaults(f=cmd_assets)

    command = subparsers.add_parser("scope")
    command.add_argument("asset_id", type=int)
    command.add_argument("state", choices=sorted(scope.STATES))
    command.add_argument("--note", default="")
    command.set_defaults(f=cmd_scope)

    command = subparsers.add_parser("dns")
    command.add_argument("name")
    command.set_defaults(f=cmd_dns)

    command = subparsers.add_parser("diff")
    command.add_argument("org")
    command.add_argument("--hours", type=float, default=24)
    command.set_defaults(f=cmd_diff)

    command = subparsers.add_parser("findings")
    command.add_argument("--all", action="store_true")
    command.set_defaults(f=cmd_findings)

    command = subparsers.add_parser("baseline")
    command.add_argument("org")
    command.set_defaults(f=cmd_baseline)

    command = subparsers.add_parser("accept")
    command.add_argument("id", type=int)
    command.add_argument("--note", default="")
    command.set_defaults(f=cmd_accept)

    command = subparsers.add_parser("risk")
    command.add_argument("org")
    command.set_defaults(f=cmd_risk)

    command = subparsers.add_parser("web")
    command.add_argument("org")
    command.set_defaults(f=cmd_web)

    command = subparsers.add_parser("serve")
    command.add_argument("--host", default=None)
    command.add_argument("--port", type=int, default=None)
    command.add_argument(
        "--allow-remote-bind",
        action="store_true",
        help="explicitly allow non-loopback bind (requires external auth, private network and firewall)",
    )
    command.set_defaults(f=cmd_serve)

    command = subparsers.add_parser("digest")
    command.add_argument("org")
    command.add_argument("--hours", type=float, default=48)
    command.add_argument("--no-llm", action="store_true")
    command.set_defaults(f=cmd_digest)

    command = subparsers.add_parser("scan")
    command.add_argument("org")
    command.add_argument("--hours", type=float, default=48)
    command.add_argument("--limit", type=int, default=300)
    command.add_argument("--no-llm", action="store_true")
    command.add_argument("--brute", action="store_true")
    command.add_argument("--active", action="store_true")
    command.set_defaults(f=cmd_scan)

    command = subparsers.add_parser("watch")
    command.add_argument("org")
    command.add_argument("--every", type=float, default=6)
    command.add_argument("--no-llm", action="store_true")
    command.set_defaults(f=cmd_watch)

    command = subparsers.add_parser("orchestrate")
    command.add_argument("--plan", required=True)
    command.set_defaults(f=cmd_orchestrate)

    command = subparsers.add_parser("ai")
    command.add_argument("org")
    command.add_argument("question")
    command.add_argument("--advanced", action="store_true")
    command.set_defaults(f=cmd_ai)

    args = parser.parse_args()
    args.f(args)


if __name__ == "__main__":
    main()
