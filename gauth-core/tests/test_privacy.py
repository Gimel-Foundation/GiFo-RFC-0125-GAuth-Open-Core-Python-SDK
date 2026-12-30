"""Privacy export, deletion, and retention integration contracts."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from fastapi.testclient import TestClient

from gauth_core.http import AuthenticatedPrincipal, create_app
from gauth_core.privacy import PrivacyService, RetentionPolicy


class FakePrivacyStore:
    def __init__(self):
        self.export_calls = []
        self.delete_calls = []
        self.retention_calls = []
        self.subject_records = {"agent-1": {"mandates": [{"id": "m-1"}]}}

    def export_subject(self, subject_id, *, requested_by):
        self.export_calls.append((subject_id, requested_by))
        return self.subject_records.get(subject_id, {})

    def delete_subject(
        self,
        subject_id,
        *,
        requested_by,
        idempotency_key,
        request_id,
    ):
        self.delete_calls.append(
            (subject_id, requested_by, idempotency_key, request_id)
        )
        deleted = self.subject_records.pop(subject_id, None)
        return {"status": "completed" if deleted is not None else "already_deleted"}

    def apply_retention(self, policy, *, now):
        self.retention_calls.append((policy, now))
        return {"deleted_counts": {"protocol_sessions": 2}}


def test_privacy_service_exports_and_deletes_scoped_subject_data():
    store = FakePrivacyStore()
    service = PrivacyService(store)

    exported = service.export_subject("agent-1", requested_by="privacy-admin")
    deleted = service.delete_subject(
        "agent-1",
        requested_by="privacy-admin",
        idempotency_key="delete-001",
        request_id="request-001",
    )
    repeated = service.delete_subject(
        "agent-1",
        requested_by="privacy-admin",
        idempotency_key="delete-001",
        request_id="request-001",
    )

    assert exported["data"] == {"mandates": [{"id": "m-1"}]}
    assert store.export_calls == [("agent-1", "privacy-admin")]
    assert deleted == {"status": "completed", "request_id": "request-001"}
    assert repeated["status"] == "already_deleted"
    assert store.delete_calls[0] == (
        "agent-1",
        "privacy-admin",
        "delete-001",
        "request-001",
    )


def test_privacy_service_applies_only_an_explicit_timezone_aware_policy():
    store = FakePrivacyStore()
    service = PrivacyService(store)
    policy = RetentionPolicy({"protocol_sessions": 30, "old_exports": 7})
    now = datetime(2026, 12, 29, tzinfo=timezone.utc)

    result = service.apply_retention(policy, now=now)

    assert result == {"deleted_counts": {"protocol_sessions": 2}}
    assert store.retention_calls == [(policy, now)]
    with pytest.raises(TypeError, match="RetentionPolicy"):
        service.apply_retention({"protocol_sessions": 30}, now=now)
    with pytest.raises(ValueError, match="timezone-aware"):
        service.apply_retention(policy, now=datetime(2026, 12, 29))


@pytest.mark.parametrize(
    "periods",
    [
        {"": 10},
        {"mandates": -1},
        {"mandates": True},
        {"mandates": "30"},
    ],
)
def test_retention_policy_rejects_invalid_periods(periods):
    with pytest.raises(ValueError):
        RetentionPolicy(periods)


def test_privacy_routes_require_permissions_and_use_verified_actor():
    store = FakePrivacyStore()
    events = []
    permissions = []

    def authorizer(_request, permission):
        permissions.append(permission)
        return AuthenticatedPrincipal("verified-privacy-admin")

    client = TestClient(
        create_app(
            production_mode=False,
            privacy_store=store,
            api_authorizer=authorizer,
            audit_sink=events.append,
        )
    )

    exported = client.post(
        "/gauth/privacy/v1/subject-data/export",
        json={"subject_id": "agent-1"},
    )
    deleted = client.request(
        "DELETE",
        "/gauth/privacy/v1/subject-data",
        json={"subject_id": "agent-1", "idempotency_key": "delete-001"},
    )

    assert exported.status_code == 200
    assert exported.json()["data"] == {"mandates": [{"id": "m-1"}]}
    assert store.export_calls == [("agent-1", "verified-privacy-admin")]
    assert deleted.status_code == 200
    assert deleted.json()["status"] == "completed"
    assert deleted.json()["request_id"] == deleted.headers["X-GAuth-Request-ID"]
    assert store.delete_calls[0][1:3] == ("verified-privacy-admin", "delete-001")
    assert permissions == ["privacy:export", "privacy:delete"]
    assert [event.permission for event in events] == permissions
    assert all("agent-1" not in event.path for event in events)


def test_privacy_routes_fail_closed_when_store_is_not_configured():
    events = []
    client = TestClient(
        create_app(
            production_mode=False,
            api_authorizer=lambda _request, _permission: AuthenticatedPrincipal("admin"),
            audit_sink=events.append,
        )
    )

    response = client.post(
        "/gauth/privacy/v1/subject-data/export",
        json={"subject_id": "agent-1"},
    )

    assert response.status_code == 503
    assert response.json()["detail"] == "Privacy data service is not configured"
    assert events[0].permission == "privacy:export"


def test_privacy_routes_do_not_reveal_store_errors():
    class BrokenStore(FakePrivacyStore):
        def export_subject(self, subject_id, *, requested_by):
            raise RuntimeError("PRIVATE-STORE-DETAIL")

    client = TestClient(
        create_app(
            production_mode=False,
            privacy_store=BrokenStore(),
            api_authorizer=lambda _request, _permission: AuthenticatedPrincipal("admin"),
            audit_sink=lambda _event: None,
        )
    )

    response = client.post(
        "/gauth/privacy/v1/subject-data/export",
        json={"subject_id": "agent-1"},
    )

    assert response.status_code == 503
    assert "PRIVATE-STORE-DETAIL" not in response.text
    assert response.json()["detail"] == "Privacy data service is unavailable"
