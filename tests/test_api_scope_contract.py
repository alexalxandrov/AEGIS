from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from aegis import config
from aegis.api.app import create_app


class ApiScopeContractTests(unittest.TestCase):
    def test_health_organization_seed_and_scope_contract(self):
        old_db_path, old_data_dir = config.DB_PATH, config.DATA_DIR
        try:
            with tempfile.TemporaryDirectory(prefix="aegis-api-test-") as tmp:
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

                    denied = client.post(
                        f"/api/assets/{asset_id}/scope",
                        json={"scope": "VERIFIED", "note": "", "method": "ui"},
                    )
                    self.assertEqual(denied.status_code, 422)

                    verified = client.post(
                        f"/api/assets/{asset_id}/scope",
                        json={
                            "scope": "VERIFIED",
                            "note": "Operator attests ownership for this test fixture",
                            "method": "owner_attestation",
                        },
                    )
                    self.assertEqual(verified.status_code, 200)
                    self.assertEqual(verified.json()["scope"], "VERIFIED")

                    active = client.post(
                        "/api/scans",
                        json={"org_id": org_id, "mode": "active", "confirm_active": True},
                    )
                    self.assertEqual(active.status_code, 409)
        finally:
            config.DB_PATH = old_db_path
            config.DATA_DIR = old_data_dir


if __name__ == "__main__":
    unittest.main()
