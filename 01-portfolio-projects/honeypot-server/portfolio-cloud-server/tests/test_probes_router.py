"""Tests for recon/breach probe signatures and 404 scanning burst detection."""

from __future__ import annotations

from tests.conftest import make_test_client


def test_common_recon_and_breach_probes_flagged_high() -> None:
    client, sink = make_test_client(scan_404_threshold=20)
    probe_paths = [
        ("/.env", "env_secret_probe"),
        ("/admin", "admin_panel_probe"),
        ("/wp-login.php", "wordpress_probe"),
        ("/backup.sql", "backup_dump_probe"),
        ("/.git/config", "git_repo_probe"),
    ]
    for path, expected_category in probe_paths:
        response = client.get(path)
        assert response.status_code == 404
        event = sink.events[-1]
        assert event["event_type"] == "recon_probe"
        assert event["severity"] == "high"
        assert event["details"]["probe_category"] == expected_category
        assert event["details"]["outcome"] == "denied"


def test_unknown_404_burst_triggers_scanner_burst_detected() -> None:
    client, sink = make_test_client(scan_404_threshold=3, scan_404_window_seconds=60)

    assert client.get("/random-one").status_code == 404
    assert sink.events[-1]["event_type"] == "not_found_probe"
    assert sink.events[-1]["severity"] == "low"

    assert client.get("/random-two").status_code == 404
    assert sink.events[-1]["event_type"] == "not_found_probe"

    assert client.get("/random-three").status_code == 404
    assert sink.events[-1]["event_type"] == "scanner_burst_detected"
    assert sink.events[-1]["severity"] == "high"
    assert sink.events[-1]["details"]["not_found_count"] == 3
