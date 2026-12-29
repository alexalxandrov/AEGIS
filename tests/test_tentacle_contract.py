from aegis.engine import AEGISEngine
from aegis.tentacle import BaseTentacle, Example, Tentacle
from examples.tentacle_example import ExampleTentacle


def test_legacy_tentacle_import_is_the_canonical_contract():
    assert Tentacle is BaseTentacle
    assert issubclass(Example, BaseTentacle)
    assert issubclass(ExampleTentacle, BaseTentacle)


def test_noop_example_runs_through_engine_without_external_io(tmp_path):
    engine = AEGISEngine(tmp_path / "tentacle-contract.sqlite3")
    try:
        engine.register_tentacle(ExampleTentacle.name, ExampleTentacle)

        assert engine.run_step({
            "tentacle": ExampleTentacle.name,
            "target": "example.invalid",
        })

        asset = engine.db.execute(
            "SELECT id FROM asset WHERE value=?",
            ("example.invalid",),
        ).fetchone()
        assert asset is not None
        observations = engine.db.execute(
            "SELECT COUNT(*) FROM observation WHERE asset_id=?",
            (asset["id"],),
        ).fetchone()[0]
        assert observations == 0
    finally:
        engine.db.close()
