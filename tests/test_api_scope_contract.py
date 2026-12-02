from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from aegis import config, db
from aegis.api.app import create_app


class ApiScopeContractTests(unittest.TestCase):
    def test_risk_reassessment_is_persisted_and_explainable(self):
        old_db_path, old_data_dir = config.DB_PATH, config.DATA_DIR
        try:
            with tempfile.TemporaryDirectory(prefix="aegis-risk-api-") as tmp, patch.dict(os.environ, {"AEGIS_DATA": tmp}):
                config.DATA_DIR = Path(tmp)
                config.DB_PATH = Path(tmp) / "aegis.db"
                app = create_app()
                with TestClient(app) as client:
                    org = client.post("/api/orgs", json={"name": "Risk API"}).json()
                    org_id = org["id"]
                    seed = client.post(
                        f"/api/orgs/{org_id}/seeds",
                        json={"kind": "domain", "value": "risk.example", "verified": False},
                    ).json()
                    asset_id = seed["asset_id"]

                    connection = db.connect()
                    try:
                        observation_id = connection.execute(
                            """INSERT INTO observation(asset_id,source,key,value,first_seen,last_confirmed)
                               VALUES(?,?,?,?,1,1)""",
                            (asset_id, "test", "marker", '"observed"'),
                        ).lastrowid
                        finding_id = connection.execute(
                            """INSERT INTO finding(asset_id,kind,severity,state,text,obs_ids,created)
                               VALUES(?,?,?,?,?,?,1)""",
                            (asset_id, "TEST_RISK", "high", "open", "evidence-backed test",
                             __import__("json").dumps([observation_id])),
                        ).lastrowid
                        connection.commit()
                    finally:
                        connection.close()

                    first = client.post(f"/api/orgs/{org_id}/risk/reassess")
                    self.assertEqual(first.status_code, 200)
                    first_body = first.json()
                    self.assertEqual(first_body["assessed"], 1)
                    self.assertEqual(first_body["assessments"][0]["obs_ids"], [observation_id])

                    second = client.post(f"/api/orgs/{org_id}/risk/reassess")
                    self.assertEqual(second.status_code, 200)
                    connection = db.connect()
                    try:
                        count = connection.execute(
                            "SELECT COUNT(*) FROM risk_assessment WHERE finding_id=?", (finding_id,)
                        ).fetchone()[0]
                    finally:
                        connection.close()
                    self.assertEqual(count, 2)

                    summary = client.get(f"/api/orgs/{org_id}/risk")
                    self.assertEqual(summary.status_code, 200)
                    self.assertEqual(len(summary.json()["assessments"]), 1)
                    self.assertEqual(summary.json()["assessments"][0]["finding_id"], finding_id)
        finally:
            config.DB_PATH = old_db_path
            config.DATA_DIR = old_data_dir

    def test_package_purl_can_be_seeded_for_osv_inventory(self):
        old_db_path, old_data_dir = config.DB_PATH, config.DATA_DIR
        try:
            with tempfile.TemporaryDirectory(prefix="aegis-package-api-") as tmp, patch.dict(os.environ, {"AEGIS_DATA": tmp}):
                config.DATA_DIR = Path(tmp)
                config.DB_PATH = Path(tmp) / "aegis.db"
                app = create_app()
                with TestClient(app) as client:
                    org = client.post("/api/orgs", json={"name": "Package API"}).json()
                    org_id = org["id"]
                    purl = "pkg:maven/Org.Example/Library@1.2.3"
                    created = client.post(
                        f"/api/orgs/{org_id}/seeds",
                        json={"kind": "package", "value": purl},
                    )
                    self.assertEqual(created.status_code, 201)
                    asset_id = created.json()["asset_id"]

                    connection = db.connect()
                    try:
                        row = connection.execute(
                            "SELECT kind,value FROM asset WHERE id=?", (asset_id,)
                        ).fetchone()
                    finally:
                        connection.close()
                    self.assertEqual(row["kind"], "package")
                    self.assertEqual(row["value"], purl)

                    invalid = client.post(
                        f"/api/orgs/{org_id}/seeds",
                        json={"kind": "package", "value": "pkg:pypi/requests"},
                    )
                    self.assertEqual(invalid.status_code, 422)
        finally:
            config.DB_PATH = old_db_path
            config.DATA_DIR = old_data_dir

    def test_sbom_json_api_import_creates_package_inventory(self):
        old_db_path, old_data_dir = config.DB_PATH, config.DATA_DIR
        try:
            with tempfile.TemporaryDirectory(prefix="aegis-sbom-api-") as tmp, patch.dict(os.environ, {"AEGIS_DATA": tmp}):
                config.DATA_DIR = Path(tmp)
                config.DB_PATH = Path(tmp) / "aegis.db"
                app = create_app()
                with TestClient(app) as client:
                    org = client.post("/api/orgs", json={"name": "SBOM API"}).json()
                    org_id = org["id"]
                    payload = {
                        "bomFormat": "CycloneDX",
                        "specVersion": "1.5",
                        "components": [{
                            "type": "library",
                            "name": "requests",
                            "version": "2.31.0",
                            "purl": "pkg:pypi/requests@2.31.0",
                        }],
                    }
                    response = client.post(
                        f"/api/orgs/{org_id}/sbom", json=payload
                    )
                    self.assertEqual(response.status_code, 201)
                    self.assertEqual(response.json()["packages_imported"], 1)

                    invalid = client.post(
                        f"/api/orgs/{org_id}/sbom", json={"name": "not an SBOM"}
                    )
                    self.assertEqual(invalid.status_code, 422)

                    connection = db.connect()
                    try:
                        row = connection.execute(
                            "SELECT kind,value FROM asset WHERE org_id=?", (org_id,)
                        ).fetchone()
                    finally:
                        connection.close()
                    self.assertEqual(row["kind"], "package")
                    self.assertEqual(row["value"], "pkg:pypi/requests@2.31.0")
        finally:
            config.DB_PATH = old_db_path
            config.DATA_DIR = old_data_dir

    def test_health_organization_seed_and_scope_contract(self):
        old_db_path, old_data_dir = config.DB_PATH, config.DATA_DIR
        try:
            with tempfile.TemporaryDirectory(prefix="aegis-api-test-") as tmp, patch.dict(os.environ, {"AEGIS_DATA": tmp}):
                config.DATA_DIR = Path(tmp)
                config.DB_PATH = Path(tmp) / "aegis.db"
                app = create_app()
                with TestClient(app) as client:
                    health = client.get("/api/health")
                    self.assertEqual(health.status_code, 200)
                    self.assertTrue(health.json()["ok"])

                    created = client.post("/api/orgs", json={"name": "API test"})
                    self.assertEqual(created.status_code, 201)
                    org_id = created.json()["id"]

                    seed = client.post(
                        f"/api/orgs/{org_id}/seeds",
                        json={"kind": "domain", "value": "owned.example", "verified": False},
                    )
                    self.assertEqual(seed.status_code, 201)
                    self.assertEqual(seed.json()["scope"], "CANDIDATE")
                    asset_id = seed.json()["asset_id"]

                    assets = client.get(f"/api/orgs/{org_id}/assets")
                    self.assertEqual(assets.status_code, 200)
                    self.assertEqual(assets.json()["items"][0]["scope"], "CANDIDATE")

                    verified = client.post(
                        f"/api/assets/{asset_id}/scope",
                        json={
                            "scope": "VERIFIED",
                            "note": "",
                            "method": "operator_label",
                        },
                    )
                    self.assertEqual(verified.status_code, 200)
                    self.assertEqual(verified.json()["scope"], "VERIFIED")

                    invalid_mode = client.post(
                        "/api/scans",
                        json={"org_id": org_id, "mode": "automatic"},
                    )
                    self.assertEqual(invalid_mode.status_code, 422)

                    with patch("aegis.api.app.jobs.start_run_async") as start_run:
                        active = client.post(
                            "/api/scans",
                            json={"org_id": org_id, "mode": "active", "confirm_active": True},
                        )
                        self.assertEqual(active.status_code, 202)
                        start_run.assert_called_once()
        finally:
            config.DB_PATH = old_db_path
            config.DATA_DIR = old_data_dir


if __name__ == "__main__":
    unittest.main()
