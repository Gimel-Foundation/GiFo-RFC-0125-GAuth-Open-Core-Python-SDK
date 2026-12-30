"""Typed identity and audit contracts for the HTTP integration."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable


@dataclass(frozen=True)
class AuthenticatedPrincipal:
    """Identity verified by the host application's authentication integration."""

    subject: str

    def __post_init__(self) -> None:
        if (
            not isinstance(self.subject, str)
            or not self.subject
            or self.subject.strip() != self.subject
        ):
            raise ValueError("Authenticated principal subject must be a non-empty, trimmed ID")


@dataclass(frozen=True)
class AuditEvent:
    """Minimal audit event; request bodies and credentials are deliberately excluded."""

    request_id: str
    occurred_at: str
    actor_id: str | None
    permission: str
    method: str
    path: str
    decision: str


AuditSink = Callable[[AuditEvent], Any]

