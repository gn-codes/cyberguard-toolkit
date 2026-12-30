"""How a data collector reports what it could and could not read. Nothing is ever guessed to fill a gap."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Generic, TypeVar

T = TypeVar("T")


class CollectorStatus(str, Enum):
    OK = "ok"
    PARTIAL = "partial"
    UNAVAILABLE = "unavailable"
    PERMISSION_REQUIRED = "permission_required"

    @property
    def label(self) -> str:
        return {
            CollectorStatus.OK: "OK",
            CollectorStatus.PARTIAL: "Partial",
            CollectorStatus.UNAVAILABLE: "Unavailable",
            CollectorStatus.PERMISSION_REQUIRED: "Permission required",
        }[self]

    @property
    def has_data(self) -> bool:
        return self in (CollectorStatus.OK, CollectorStatus.PARTIAL)


@dataclass(frozen=True)
class CollectorResult(Generic[T]):
    status: CollectorStatus
    data: T | None = None
    message: str = ""
    limitations: tuple[str, ...] = field(default_factory=tuple)

    @classmethod
    def ok(cls, data: T, *limitations: str) -> "CollectorResult[T]":
        return cls(CollectorStatus.OK, data, "", tuple(limitations))

    @classmethod
    def partial(cls, data: T, message: str, *limitations: str) -> "CollectorResult[T]":
        return cls(CollectorStatus.PARTIAL, data, message, tuple(limitations))

    @classmethod
    def unavailable(cls, message: str) -> "CollectorResult[T]":
        return cls(CollectorStatus.UNAVAILABLE, None, message)

    @classmethod
    def permission_required(cls, message: str) -> "CollectorResult[T]":
        return cls(CollectorStatus.PERMISSION_REQUIRED, None, message)
