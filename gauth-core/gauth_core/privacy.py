"""Privacy-operation contracts and validation for host applications."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from types import MappingProxyType
from typing import Any, Mapping, Protocol, runtime_checkable


class PrivacyRequestError(ValueError):
    """A caller-supplied privacy request field is invalid."""


@dataclass(frozen=True)
class RetentionPolicy:
    """Company-approved retention periods, expressed in days by data category.

    The SDK deliberately has no default periods. The host application supplies
    a policy approved for its own records and legal/deployment context.
    """

    days_by_category: Mapping[str, int]

    def __post_init__(self) -> None:
        if not isinstance(self.days_by_category, Mapping):
            raise ValueError("days_by_category must be a mapping")
        for category, days in self.days_by_category.items():
            if (
                not isinstance(category, str)
                or not category
                or category != category.strip()
            ):
                raise ValueError("retention categories must be non-empty strings")
            if isinstance(days, bool) or not isinstance(days, int) or days < 0:
                raise ValueError("retention periods must be non-negative integer days")
        object.__setattr__(
            self,
            "days_by_category",
            MappingProxyType(dict(self.days_by_category)),
        )


@runtime_checkable
class PrivacyDataStore(Protocol):
    """Host-provided adapter for records in SDK and company-controlled stores.

    Implementations must scope export/deletion to the verified subject ID,
    make deletion safe to retry by idempotency key, and honor their approved
    retention policy without silently removing records on legal hold.
    """

    def export_subject(
        self,
        subject_id: str,
        *,
        requested_by: str,
    ) -> Mapping[str, Any]: ...

    def delete_subject(
        self,
        subject_id: str,
        *,
        requested_by: str,
        idempotency_key: str,
        request_id: str,
    ) -> Mapping[str, Any]: ...

    def apply_retention(
        self,
        policy: RetentionPolicy,
        *,
        now: datetime,
    ) -> Mapping[str, Any]: ...


class PrivacyService:
    """Validate and dispatch privacy operations to a configured data store."""

    def __init__(self, data_store: PrivacyDataStore) -> None:
        self._data_store = data_store

    def export_subject(
        self,
        subject_id: str,
        *,
        requested_by: str,
    ) -> dict[str, Any]:
        self._validate_subject_id(subject_id)
        self._validate_requester_id(requested_by)
        result = self._data_store.export_subject(
            subject_id,
            requested_by=requested_by,
        )
        if not isinstance(result, Mapping):
            raise TypeError("Privacy data store must return a mapping for export")
        return {
            "subject_id": subject_id,
            "exported_at": datetime.now(timezone.utc).isoformat(),
            "data": dict(result),
        }

    def delete_subject(
        self,
        subject_id: str,
        *,
        requested_by: str,
        idempotency_key: str,
        request_id: str,
    ) -> dict[str, Any]:
        self._validate_subject_id(subject_id)
        self._validate_requester_id(requested_by)
        if (
            not isinstance(idempotency_key, str)
            or not idempotency_key
            or idempotency_key != idempotency_key.strip()
            or len(idempotency_key) > 128
        ):
            raise PrivacyRequestError(
                "idempotency_key must be a non-empty ID up to 128 characters"
            )
        if not isinstance(request_id, str) or not request_id.strip():
            raise ValueError("request_id must be a non-empty string")
        result = self._data_store.delete_subject(
            subject_id,
            requested_by=requested_by,
            idempotency_key=idempotency_key,
            request_id=request_id,
        )
        if not isinstance(result, Mapping):
            raise TypeError("Privacy data store must return a mapping for deletion")
        return {**dict(result), "request_id": request_id}

    def apply_retention(
        self,
        policy: RetentionPolicy,
        *,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        if not isinstance(policy, RetentionPolicy):
            raise TypeError("An approved RetentionPolicy is required")
        effective_now = now or datetime.now(timezone.utc)
        if effective_now.tzinfo is None or effective_now.utcoffset() is None:
            raise ValueError("now must be timezone-aware")
        result = self._data_store.apply_retention(policy, now=effective_now)
        if not isinstance(result, Mapping):
            raise TypeError("Privacy data store must return a mapping for retention")
        return dict(result)

    @staticmethod
    def _validate_subject_id(subject_id: str) -> None:
        if (
            not isinstance(subject_id, str)
            or not subject_id
            or subject_id != subject_id.strip()
            or len(subject_id) > 256
        ):
            raise PrivacyRequestError(
                "subject_id must be a non-empty ID up to 256 characters"
            )

    @staticmethod
    def _validate_requester_id(requested_by: str) -> None:
        if (
            not isinstance(requested_by, str)
            or not requested_by
            or requested_by != requested_by.strip()
            or len(requested_by) > 1_024
        ):
            raise ValueError("requested_by must be a non-empty verified identity")
