from aegis import db
from aegis.graph import Graph


def test_graph_reconstructs_edge_state_at_each_timestamp():
    connection = db.connect(":memory:")
    try:
        graph = Graph(connection)
        graph.add_edge(
            10, 20, "resolves_to", confidence=0.8, obs_ids=[9, 3], observed_at=100.0
        )

        assert graph.edges_at(99.0) == []
        at_first_sighting = graph.edges_at(100.0)
        assert len(at_first_sighting) == 1
        assert at_first_sighting[0]["src"] == 10
        assert at_first_sighting[0]["dst"] == 20
        assert at_first_sighting[0]["confidence"] == 0.8
        assert at_first_sighting[0]["obs_ids"] == [3, 9]

        graph.remove_edge(10, 20, "resolves_to", observed_at=200.0)
        assert len(graph.edges_at(199.0)) == 1
        assert graph.edges_at(200.0) == []

        # A repeated removal must not append duplicate inactive events.
        graph.remove_edge(10, 20, "resolves_to", observed_at=201.0)
        event_count = connection.execute(
            "SELECT COUNT(*) FROM graph_edge_event WHERE src=10 AND dst=20 AND rel='resolves_to'"
        ).fetchone()[0]
        assert event_count == 2

        graph.add_edge(
            10, 20, "resolves_to", confidence=0.9, obs_ids=[11], observed_at=300.0
        )
        assert graph.edges_at(299.0) == []
        restored = graph.edges_at(300.0)
        assert len(restored) == 1
        assert restored[0]["confidence"] == 0.9
        assert restored[0]["obs_ids"] == [11]
    finally:
        connection.close()

