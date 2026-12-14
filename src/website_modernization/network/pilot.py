"""Optional restrictions applied at the existing network boundaries."""

from concurrent.futures import CancelledError
from contextvars import ContextVar
from typing import Protocol

from .budget import Budget
from .policy import ResolverConfig


class PilotStop(CancelledError):
    """Stop the entire pilot through the tools' cancellation paths."""


class Restrictions(Protocol):
    def destination(self, host: str, scheme: str) -> None: ...
    def dns(
        self, name: str, kind: str, resolver: ResolverConfig, budget: Budget, tcp: bool
    ) -> None: ...
    def alias(self, name: str, kind: str) -> None: ...
    def connect(self, address: str, port: int, budget: Budget) -> None: ...
    def http(self, scheme: str, host: str, path: bytes) -> None: ...
    def status(self, status: int) -> None: ...


active: ContextVar[Restrictions | None] = ContextVar("pilot_restrictions", default=None)
