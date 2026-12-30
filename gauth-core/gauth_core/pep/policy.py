"""Trusted server-side authorization policy for PEP requests."""

from __future__ import annotations

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Mapping


@dataclass(frozen=True)
class ActionPolicy:
    """Allowed request parameters, required parameters, and value rules for one action."""

    required_parameters: frozenset[str] = frozenset()
    allowed_values: Mapping[str, frozenset[Any]] = field(default_factory=dict)
    allowed_parameters: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        if isinstance(self.required_parameters, (str, bytes)):
            raise ValueError("Required parameters must be a collection of field names")
        if isinstance(self.allowed_parameters, (str, bytes)):
            raise ValueError("Allowed parameters must be a collection of field names")
        required = frozenset(self.required_parameters)
        allowed_parameters = frozenset(self.allowed_parameters)
        allowed = {
            name: frozenset({values} if isinstance(values, (str, bytes)) else values)
            for name, values in self.allowed_values.items()
        }
        if any(not isinstance(name, str) or not name for name in required):
            raise ValueError("Required parameter names must be non-empty strings")
        if any(not isinstance(name, str) or not name for name in allowed_parameters):
            raise ValueError("Allowed parameter names must be non-empty strings")
        if any(not isinstance(name, str) or not name for name in allowed):
            raise ValueError("Allowed-value parameter names must be non-empty strings")
        if not required.issubset(allowed_parameters):
            raise ValueError("Every required parameter must be explicitly allowed")
        if not set(allowed).issubset(allowed_parameters):
            raise ValueError("Every parameter with allowed values must be explicitly allowed")
        object.__setattr__(self, "required_parameters", required)
        object.__setattr__(self, "allowed_values", MappingProxyType(allowed))
        object.__setattr__(self, "allowed_parameters", allowed_parameters)

    @classmethod
    def from_config(cls, value: ActionPolicy | Mapping[str, Any]) -> ActionPolicy:
        if isinstance(value, cls):
            return value
        return cls(
            required_parameters=value.get("required_parameters", ()),
            allowed_values={
                name: values
                for name, values in value.get("allowed_values", {}).items()
            },
            allowed_parameters=value.get("allowed_parameters", ()),
        )

    def validate(self, parameters: Mapping[str, Any]) -> list[tuple[str, str]]:
        errors: list[tuple[str, str]] = []
        for name in sorted(parameters, key=lambda item: str(item)):
            if not isinstance(name, str) or name not in self.allowed_parameters:
                errors.append(("ACTION_PARAMETER_NOT_ALLOWED", str(name)))
        for name in sorted(self.required_parameters):
            value = parameters.get(name)
            if value is None or (isinstance(value, str) and not value.strip()):
                errors.append(("ACTION_DETAILS_MISSING", name))
        for name, allowed in self.allowed_values.items():
            value = parameters.get(name)
            if value is None or (isinstance(value, str) and not value.strip()):
                errors.append(("ACTION_DETAILS_MISSING", name))
            else:
                try:
                    allowed_value = value in allowed
                except TypeError:
                    allowed_value = False
                if not allowed_value:
                    errors.append(("ACTION_DETAIL_NOT_ALLOWED", name))
        return errors
