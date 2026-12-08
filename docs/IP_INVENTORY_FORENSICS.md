# IP inventory forensic audit

Run the read-only audit:

    python tools/ip_inventory_forensics.py --db data/aegis.db --compact

To save a full JSON report locally:

    python tools/ip_inventory_forensics.py --db data/aegis.db --json-out reports/ip-inventory-forensics.json

The utility is deliberately read-only. It opens SQLite with mode=ro, enables
PRAGMA query_only=ON, and does not run migrations or create tables.

It classifies every asset.kind='ip' row as a valid global IP, a non-global
IP, or a malformed literal (hostname/domain, URL/path, or other invalid value).
For malformed rows it collects:

- same-organization domain/hostname/URL counterparts;
- observations attached to the malformed asset;
- current graph edges, graph events and graph history references;
- observation IDs cited by graph rows and whether those observations exist;
- direct references to the asset ID in other tables.

graph_edge_event rows are reported separately from edge: event rows are
temporal sightings, not additional current edges. The tool does not infer that
an edge should be redirected to a matching domain asset. Such a decision
requires review of source/destination semantics and evidence provenance.

The JSON output may contain internal inventory values and evidence metadata.
Keep reports local and do not commit real database reports to Git.

## Validation

    python -m pytest -q tests/test_ip_inventory_forensics.py
    python -m compileall -q tools/ip_inventory_forensics.py
