"""Optional restrictions applied at the existing network boundaries."""

from concurrent.futures import CancelledError
from contextvars import ContextVar
from typing import TYPE_CHECKING, Protocol

from .budget import Budget
from .policy import ResolverConfig

if TYPE_CHECKING:
    from ..models.dns import DNSQueryResult


class PilotStop(CancelledError):
    """Stop the entire pilot through the tools' cancellation paths."""


class Restrictions(Protocol):
    def remaining(self) -> float: ...
    def destination(self, host: str, scheme: str) -> None: ...
    def dns(
        self, name: str, kind: str, resolver: ResolverConfig, budget: Budget, tcp: bool
    ) -> None: ...
    def dns_observation(self, query: "DNSQueryResult") -> None: ...
    def alias(self, name: str, kind: str) -> None: ...
    def connect(self, address: str, port: int, budget: Budget) -> None: ...
    def http(self, scheme: str, host: str, path: bytes) -> None: ...
    def status(self, status: int) -> None: ...


active: ContextVar[Restrictions | None] = ContextVar("pilot_restrictions", default=None)


def io_timeout(budget: Budget) -> float:
    """Clamp each socket operation to its tool budget and current authorization."""
    restrictions = active.get()
    window = restrictions.remaining() if restrictions is not None else float("inf")
    return min(budget.require_remaining(), window)


def check_after_io() -> None:
    restrictions = active.get()
    if restrictions is not None:
        restrictions.remaining()
