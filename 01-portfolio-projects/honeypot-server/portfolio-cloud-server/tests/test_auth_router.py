"""Tests for monitored /login router: malformed payloads, no password logging, lockout|honeypot modes."""

from __future__ import annotations

from tests.conftest import make_test_client


def test_malformed_and_non_object_payloads_handled_safely() -> None:
    client, sink = make_test_client()
    malformed_bodies = [
        b"",
        b"{not valid json",
        b"[]",
        b'"just a string"',
        b"12345",
        b"null",
        b'{"username": "", "password": "secret"}',
        b'{"username": 123, "password": "secret"}',
        b'{"username": "admin", "password": 999}',
    ]
    for raw in malformed_bodies:
        response = client.post(
            "/login", content=raw, headers={"content-type": "application/json"}
        )
        assert response.status_code == 400
        assert sink.events[-1]["event_type"] == "auth_malformed_payload"
        assert sink.events[-1]["severity"] == "medium"


def test_plaintext_passwords_are_never_logged() -> None:
    client, sink = make_test_client(auth_brute_force_threshold=2, auth_mode="honeypot")
    secret_pw = "SuperSecret-NeverLogThis-98765!"

    for _ in range(3):
        resp = client.post(
            "/login", json={"username": "admin", "password": secret_pw}
        )
        assert resp.status_code == 401

    assert len(sink.raw_lines) == 3
    for raw_line in sink.raw_lines:
        assert secret_pw not in raw_line


def test_lockout_mode_detects_brute_force_and_locks_out_ip() -> None:
    client, sink = make_test_client(
        auth_mode="lockout",
        auth_brute_force_threshold=3,
        auth_brute_force_window_seconds=300,
        auth_lockout_seconds=120,
    )

    # First 2 attempts -> 401 auth_failure
    for attempt in (1, 2):
        resp = client.post(
            "/login", json={"username": "root", "password": f"guess-{attempt}"}
        )
        assert resp.status_code == 401
        assert sink.events[-1]["event_type"] == "auth_failure"
        assert sink.events[-1]["severity"] == "medium"

    # 3rd attempt hits threshold -> 429 brute_force_detected
    resp_bf = client.post("/login", json={"username": "root", "password": "guess-3"})
    assert resp_bf.status_code == 429
    assert "retry-after" in resp_bf.headers
    assert sink.events[-1]["event_type"] == "brute_force_detected"
    assert sink.events[-1]["severity"] == "high"
    assert sink.events[-1]["details"]["mode"] == "lockout"

    # 4th attempt while locked out -> 429 auth_locked_out
    resp_locked = client.post("/login", json={"username": "root", "password": "guess-4"})
    assert resp_locked.status_code == 429
    assert sink.events[-1]["event_type"] == "auth_locked_out"
    assert sink.events[-1]["severity"] == "high"


def test_honeypot_mode_alerts_without_locking_out() -> None:
    client, sink = make_test_client(
        auth_mode="honeypot",
        auth_brute_force_threshold=2,
        auth_brute_force_window_seconds=300,
    )

    # 1st attempt -> 401 auth_failure
    assert (
        client.post("/login", json={"username": "ops", "password": "pw1"}).status_code
        == 401
    )
    assert sink.events[-1]["event_type"] == "auth_failure"

    # 2nd attempt -> 401 brute_force_detected (high)
    assert (
        client.post("/login", json={"username": "ops", "password": "pw2"}).status_code
        == 401
    )
    assert sink.events[-1]["event_type"] == "brute_force_detected"
    assert sink.events[-1]["severity"] == "high"
    assert sink.events[-1]["details"]["mode"] == "honeypot"

    # 3rd & 4th attempts continue returning 401 and escalate to critical at 2x threshold
    client.post("/login", json={"username": "ops", "password": "pw3"})
    resp_4 = client.post("/login", json={"username": "ops", "password": "pw4"})
    assert resp_4.status_code == 401
    assert sink.events[-1]["event_type"] == "brute_force_detected"
    assert sink.events[-1]["severity"] == "critical"
