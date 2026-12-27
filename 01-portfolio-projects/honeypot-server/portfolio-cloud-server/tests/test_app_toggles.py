"""Tests for /healthz, surface hardening (OpenAPI docs), and independent router toggles."""

from __future__ import annotations

from tests.conftest import make_test_client


def test_healthz_returns_ok_and_is_quiet_in_siem_logs() -> None:
    client, sink = make_test_client()
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert sink.events == []


def test_root_returns_minimal_payload_and_logs_info() -> None:
    client, sink = make_test_client()
    response = client.get("/")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"
    assert len(sink.events) == 1
    assert sink.events[0]["event_type"] == "root_access"
    assert sink.events[0]["severity"] == "info"


def test_openapi_docs_disabled_by_default_and_toggleable() -> None:
    client_default, _ = make_test_client(enable_probes_router=False)
    assert client_default.get("/docs").status_code == 404
    assert client_default.get("/redoc").status_code == 404
    assert client_default.get("/openapi.json").status_code == 404

    client_docs, _ = make_test_client(enable_docs=True, enable_probes_router=False)
    assert client_docs.get("/openapi.json").status_code == 200
    assert client_docs.get("/docs").status_code == 200


def test_disable_files_router_only() -> None:
    client, _ = make_test_client(
        enable_files_router=False,
        enable_auth_router=True,
        enable_probes_router=False,
    )
    assert client.get("/files").status_code == 404
    assert client.get("/files/public_notice.txt").status_code == 404
    # Auth router remains active
    assert (
        client.post("/login", json={"username": "admin", "password": "pw"}).status_code
        == 401
    )


def test_disable_auth_router_only() -> None:
    client, _ = make_test_client(
        enable_files_router=True,
        enable_auth_router=False,
        enable_probes_router=False,
    )
    assert (
        client.post("/login", json={"username": "admin", "password": "pw"}).status_code
        == 404
    )
    # Files router remains active
    assert client.get("/files/public_notice.txt").status_code == 200


def test_disable_probes_router_only() -> None:
    client, sink = make_test_client(
        enable_files_router=True,
        enable_auth_router=True,
        enable_probes_router=False,
    )
    response = client.get("/.env")
    assert response.status_code == 404
    assert all(e["event_type"] != "recon_probe" for e in sink.events)
    assert client.get("/files/public_notice.txt").status_code == 200
