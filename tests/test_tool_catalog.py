from aegis.tentacles import tool_catalog


def test_tool_inventory_only_detects_local_binaries(monkeypatch):
    calls = []

    def fake_which(binary):
        calls.append(binary)
        return "/usr/bin/nmap" if binary == "nmap" else None

    monkeypatch.setattr(tool_catalog.shutil, "which", fake_which)
    rows = tool_catalog.inventory()

    assert len(rows) == len(tool_catalog.TOOLS)
    assert all("auth" in row and "purpose" in row for row in rows)
    assert next(row for row in rows if row["binary"] == "nmap")["installed"] is True
    assert all(row["installed"] is False for row in rows if row["binary"] != "nmap")
    assert len(calls) == len(tool_catalog.TOOLS)
