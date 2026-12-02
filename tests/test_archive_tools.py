from types import SimpleNamespace
from unittest.mock import patch

from aegis import db
from aegis.tentacles import pd_tools


def _inventory():
    connection = db.connect(":memory:")
    connection.execute(
        "INSERT INTO organization(name,created) VALUES('Archive probe test',1)"
    )
    connection.execute(
        "INSERT INTO seed(org_id,kind,value,verified,created) VALUES(1,'domain','example.com',0,1)"
    )
    connection.commit()
    return connection


def test_gau_imports_only_same_domain_urls_without_fetching_them():
    connection = _inventory()
    output = "\n".join([
        "https://example.com/CaseSensitive?Token=ABC#section",
        "https://www.example.com/path",
        "https://evil-example.com/",
        "https://example.com.attacker.test/",
        "javascript:alert(1)",
        "https://user@example.com/private",
        "ftp://example.com/archive",
    ])

    def fake_run(command, **kwargs):
        assert command == ["gau", "--subs", "example.com"]
        assert kwargs["timeout"] <= 120
        assert kwargs["stdout"] is not None
        kwargs["stdout"].write(output.encode("utf-8"))
        kwargs["stdout"].flush()
        return SimpleNamespace(returncode=0, stderr="")

    try:
        with patch.object(pd_tools, "available", return_value=True), patch.object(
            pd_tools.subprocess, "run", side_effect=fake_run
        ) as run:
            first = pd_tools.enrich_archive_urls(connection, 1, "gau", limit=50)
            second = pd_tools.enrich_archive_urls(connection, 1, "gau", limit=50)

        assert first["assets_new"] == 2
        assert first["urls_seen"] == 2
        assert second["assets_new"] == 0
        assert second["urls_seen"] == 0
        assert second["cached"] == 1
        assert run.call_count == 1

        urls = {
            row["value"]
            for row in connection.execute(
                "SELECT value FROM asset WHERE kind='url'"
            ).fetchall()
        }
        assert urls == {
            "https://example.com/CaseSensitive?Token=ABC",
            "https://www.example.com/path",
        }
        assert connection.execute(
            "SELECT COUNT(*) FROM edge WHERE rel='historical_url'"
        ).fetchone()[0] == 2
        evidence = connection.execute(
            "SELECT COUNT(*) FROM observation WHERE source='gau' AND key='historical_url'"
        ).fetchone()[0]
        assert evidence == 2
    finally:
        connection.close()


def test_waybackurls_uses_stdin_and_filters_foreign_hosts():
    connection = _inventory()

    def fake_run(command, **kwargs):
        assert command == ["waybackurls"]
        assert kwargs["input"] == "example.com\n"
        kwargs["stdout"].write(
            b"https://example.com/a\nhttps://sub.example.com/b\nhttps://other.test/x\n"
        )
        kwargs["stdout"].flush()
        return SimpleNamespace(returncode=0, stderr="")

    try:
        with patch.object(pd_tools, "available", return_value=True), patch.object(
            pd_tools.subprocess, "run", side_effect=fake_run
        ):
            result = pd_tools.enrich_archive_urls(connection, 1, "waybackurls", limit=10)

        assert result["assets_new"] == 2
        assert result["urls_seen"] == 2
        urls = {
            row["value"] for row in connection.execute(
                "SELECT value FROM asset WHERE kind='url'"
            ).fetchall()
        }
        assert urls == {"https://example.com/a", "https://sub.example.com/b"}
    finally:
        connection.close()


def test_archive_probe_requires_an_explicit_supported_binary():
    connection = _inventory()
    try:
        with patch.object(pd_tools, "available", return_value=False):
            try:
                pd_tools.enrich_archive_urls(connection, 1, "gau")
            except FileNotFoundError as exc:
                assert str(exc) == "gau"
            else:
                raise AssertionError("missing archive binary must be reported")
    finally:
        connection.close()
