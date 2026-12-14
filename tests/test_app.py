"""Automated test suite for PollutionMonitoring Flask application."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import create_app
from models import compute_sha256


@pytest.fixture()
def client(tmp_path):
    db_file = str(tmp_path / "test_db.db")
    app = create_app(db_path=db_file)
    app.config["TESTING"] = True
    with app.test_client() as test_client:
        yield test_client


def _login(client, username: str, password: str):
    return client.post(
        "/api/login",
        json={"username": username, "password": password},
    )


def test_seed_data_and_sha256_auth(client):
    # Unauthenticated requests redirect on HTML and 401 on API
    assert client.get("/").status_code == 302
    assert client.get("/api/sources").status_code == 401

    # Invalid password fails
    bad = _login(client, "admin", "wrong")
    assert bad.status_code == 401

    # Valid admin login
    ok = _login(client, "admin", "admin")
    assert ok.status_code == 200
    assert ok.get_json()["user"]["role"] == "Admin"

    # Seeded sources and emissions exist
    sources = client.get("/api/sources").get_json()["sources"]
    assert len(sources) == 2
    assert sources[0]["name"] == "ТЭЦ-1"

    emissions = client.get("/api/emissions").get_json()["emissions"]
    assert len(emissions) == 3

    # Verify SHA-256 matches uppercase hex
    assert compute_sha256("admin") == (
        "8C6976E5B5410415BDE908BD4DEE15DFB167A9C873FC4BB8A81F6F2AB448A918"
    )


def test_master_detail_and_analytics(client):
    _login(client, "user", "user")

    sources = client.get("/api/sources").get_json()["sources"]
    tec1_id = sources[0]["id"]
    azot_id = sources[1]["id"]

    # Master-detail filter
    tec1_emissions = client.get(f"/api/emissions?source_id={tec1_id}").get_json()["emissions"]
    assert len(tec1_emissions) == 2

    # Min / Max analytics
    min_em = client.get("/api/emissions?filter=min").get_json()["emissions"]
    assert len(min_em) == 1
    assert min_em[0]["count"] == 42.0

    max_em = client.get("/api/emissions?filter=max").get_json()["emissions"]
    assert len(max_em) == 1
    assert max_em[0]["count"] == 310.8

    # Summary per source
    summary = client.get(f"/api/sources/{tec1_id}/summary").get_json()
    assert summary["source_name"] == "ТЭЦ-1"
    assert summary["total"] == 167.5

    summary2 = client.get(f"/api/sources/{azot_id}/summary").get_json()
    assert summary2["total"] == 310.8


def test_rbac_operator_vs_admin(client):
    _login(client, "user", "user")

    # Operator cannot open /admin or manage sources or delete emissions
    assert client.get("/admin").status_code == 302
    assert client.get("/api/admin/users").status_code == 403
    assert client.post("/api/sources", json={"name": "Завод", "address": "ул. 1"}).status_code == 403
    assert client.put("/api/sources/1", json={"name": "X", "address": "Y"}).status_code == 403
    assert client.delete("/api/sources/1").status_code == 403
    assert client.delete("/api/emissions/1").status_code == 403

    # Operator CAN add and edit emissions
    created = client.post(
        "/api/emissions",
        json={
            "source_id": 1,
            "substance": "Сажа",
            "count": 15.25,
            "date": "2026-12-10",
        },
    )
    assert created.status_code == 201
    em_id = created.get_json()["emission"]["id"]

    updated = client.put(
        f"/api/emissions/{em_id}",
        json={
            "source_id": 1,
            "substance": "Сажа (обновл.)",
            "count": 20.5,
            "date": "2026-12-11",
        },
    )
    assert updated.status_code == 200
    assert updated.get_json()["emission"]["count"] == 20.5


def test_admin_crud_cascade_and_audit(client):
    _login(client, "admin", "admin")

    # Create source and emission, then delete source -> cascades emission
    src_resp = client.post(
        "/api/sources",
        json={"name": "Котельная №2", "address": "ул. Мира, 8"},
    )
    assert src_resp.status_code == 201
    src_id = src_resp.get_json()["source"]["id"]

    em_resp = client.post(
        "/api/emissions",
        json={"source_id": src_id, "substance": "Пыль", "count": 12.0, "date": "2026-12-14"},
    )
    assert em_resp.status_code == 201

    del_resp = client.delete(f"/api/sources/{src_id}")
    assert del_resp.status_code == 200

    remaining = client.get(f"/api/emissions?source_id={src_id}").get_json()["emissions"]
    assert remaining == []

    # Admin user management & guards
    users = client.get("/api/admin/users").get_json()["users"]
    admin_user = next(u for u in users if u["username"] == "admin")
    operator_user = next(u for u in users if u["username"] == "user")

    # Cannot change own role or delete self
    assert client.post(f"/api/admin/users/{admin_user['id']}/toggle-role").status_code == 400
    assert client.delete(f"/api/admin/users/{admin_user['id']}").status_code == 400

    # Can create, toggle role, reset password, and delete another user
    new_u = client.post(
        "/api/admin/users",
        json={"username": "eco_mgr", "password": "secret", "role": "User"},
    )
    assert new_u.status_code == 201
    new_id = new_u.get_json()["user"]["id"]

    toggled = client.post(f"/api/admin/users/{new_id}/toggle-role")
    assert toggled.status_code == 200
    assert toggled.get_json()["user"]["role"] == "Admin"

    reset = client.post(
        f"/api/admin/users/{operator_user['id']}/reset-password",
        json={"password": "user2"},
    )
    assert reset.status_code == 200

    deleted = client.delete(f"/api/admin/users/{new_id}")
    assert deleted.status_code == 200

    # Audit log has entries and can be filtered and cleared
    audit = client.get("/api/admin/audit").get_json()
    assert len(audit["logs"]) >= 5
    assert "admin" in audit["usernames"]

    cleared = client.delete("/api/admin/audit")
    assert cleared.status_code == 200
    after_clear = client.get("/api/admin/audit").get_json()["logs"]
    assert len(after_clear) == 1
    assert after_clear[0]["action"] == "Очистка"
