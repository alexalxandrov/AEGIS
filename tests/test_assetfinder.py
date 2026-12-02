from types import SimpleNamespace
from unittest.mock import patch

from aegis import db
from aegis.tentacles import pd_tools


def test_assetfinder_runs_passively_and_filters_foreign_hosts():
    connection = db.connect(":memory:")
    try:
        connection.execute(
            "INSERT INTO organization(name,created) VALUES('Assetfinder test',1)"
        )
        connection.execute(
            "INSERT INTO seed(org_id,kind,value,verified,created) VALUES(1,'domain','example.com',0,1)"
        )
        connection.commit()
        output = "\n".join([
            "www.example.com",
            "api.example.com",
            "evil-example.com",
            "example.com.attacker.test",
            "127.0.0.1",
            "*.wild.example.com",
        ])
        with patch.object(pd_tools, "available", return_value=True), patch.object(
            pd_tools.subprocess, "run",
            return_value=SimpleNamespace(returncode=0, stdout=output, stderr=""),
        ) as run:
            result = pd_tools.enrich_assetfinder(connection, 1)

        assert result["assets_new"] == 2
        assert result["source_errors"] == []
        command = run.call_args.args[0]
        assert command == ["assetfinder", "--subs-only", "example.com"]
        domains = {
            row["value"] for row in connection.execute(
                "SELECT value FROM asset WHERE kind='domain'"
            ).fetchall()
        }
        assert domains == {"example.com", "www.example.com", "api.example.com"}
        assert connection.execute(
            "SELECT COUNT(*) FROM edge WHERE rel='has_subdomain'"
        ).fetchone()[0] == 2
    finally:
        connection.close()


def test_assetfinder_is_optional_when_binary_is_missing():
    connection = db.connect(":memory:")
    try:
        connection.execute(
            "INSERT INTO organization(name,created) VALUES('Assetfinder missing',1)"
        )
        connection.execute(
            "INSERT INTO seed(org_id,kind,value,verified,created) VALUES(1,'domain','example.com',0,1)"
        )
        connection.commit()
        with patch.object(pd_tools, "available", return_value=False):
            try:
                pd_tools.enrich_assetfinder(connection, 1)
            except FileNotFoundError as exc:
                assert str(exc) == "assetfinder"
            else:
                raise AssertionError("missing Assetfinder binary must be reported")
    finally:
        connection.close()
