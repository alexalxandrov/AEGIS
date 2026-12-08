# AEGIS IP inventory repair

## Default: dry-run only

    python tools/repair_ip_inventory.py --db data/aegis.db --json-out /tmp/ip-repair-plan.json

The database is opened with SQLite read-only mode and PRAGMA query_only=ON.
The script reports proposed asset reclassification, graph relation changes,
evidence links and blockers. It does not write to the database.

## Apply

Only after reviewing the complete dry-run report:

    python tools/repair_ip_inventory.py --db data/aegis.db --apply

Apply mode creates an online SQLite backup under data/backups/ before opening
the writer transaction. It then rechecks that the database has not changed,
applies the whole migration in one transaction, runs foreign_key_check and
integrity_check, and rolls back on any failure.

## Repair policy

- A malformed hostname stored as kind=ip is retyped to domain, retaining its
  asset ID, value, scope and timestamps.
- If the same organization already has an exact name counterpart, the old row
  is retained as legacy_dns_alias (is_alive=0) and graph edges are redirected
  to the existing canonical asset. No asset row is deleted.
- A URL stored as an IP is retyped as url; its value and ID are retained.
- Valid private/link-local IP literals remain kind=ip. They are not malformed.
- Edges with an exact matching dns_CNAME observation become cname_to.
  Edges supported only by dns_A/dns_AAAA hostname values become
  dns_name_answer, not resolves_to. The selected observation ID is attached
  through edge.evidence_obs (or edge.obs_ids when available).
- An edge with no exact source DNS observation blocks application. The tool
  never invents supporting evidence.
- References to merged aliases outside edge block application for manual
  review. Potential edge uniqueness collisions also block application.
- Every changed asset and edge is recorded in ip_inventory_repair_log,
  including before/after JSON. Observations are never rewritten or deleted.

## Validation

    python -m pytest -q tests/test_repair_ip_inventory.py
    python -m compileall -q tools/repair_ip_inventory.py

The first database run should always be the dry-run. Do not merge this change
into the runtime branch or run --apply without reviewing the generated plan.
