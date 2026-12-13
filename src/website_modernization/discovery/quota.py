"""Run-local reservations. The accepted process limiter remains inside T05."""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from time import monotonic
from typing import Callable
from uuid import UUID

from ..models.registration import RegistrationToolResult
from ..network.registry import RegistryManifest
from .contracts import QuotaDecision


@dataclass(frozen=True)
class VerifiedQuota:
    source: str
    version: str
    transactions: int
    minimum_interval: int

    def __post_init__(self) -> None:
        if (
            not self.source
            or not self.version
            or self.transactions <= 0
            or self.minimum_interval < 1
        ):
            raise ValueError("A verified quota requires a positive limit and source.")


@dataclass
class _RegistryState:
    reserved: int = 0
    active: bool = False
    next_allowed: float = 0
    stop: str | None = None


# No verified operational registry quotas are available for this release.
_VERIFIED_QUOTAS: Mapping[str, VerifiedQuota] = {}


class RegistryCoordinator:
    def __init__(self, clock: Callable[[], float] = monotonic) -> None:
        self._clock = clock
        self._registries: dict[str, _RegistryState] = {}

    def enter(self, audit_id: UUID, manifest: RegistryManifest, domain: str) -> QuotaDecision:
        policy = _VERIFIED_QUOTAS.get(manifest.registry_id)
        key: str | None = manifest.registry_id
        state = self._registries.setdefault(manifest.registry_id, _RegistryState())
        reserved = 0
        if not manifest.supports(domain):
            reason = "unsupported_registry"
            key = None
        elif manifest.access != "approved":
            reason = "registry_access_unverified"
        elif policy is None:
            reason = "registry_quota_unverified"
        elif state.stop is not None:
            reason = state.stop
        elif state.active:
            reason = "registry_reservation_active"
        elif self._clock() < state.next_allowed:
            reason = "registry_cooldown"
        elif state.reserved + 4 > policy.transactions:
            reason = "registry_quota_exhausted"
        else:
            reason = "registry_reserved"
            # One request plus three permitted follows, without refunds.
            reserved = 4
            state.reserved += reserved
            state.active = True
        return QuotaDecision(
            audit_id=audit_id,
            registry_id=key,
            source=policy.source if policy else manifest.source,
            policy_version=policy.version if policy else manifest.version,
            decided_at=datetime.now(UTC),
            reason=reason,
            reserved_transactions=reserved,
            remaining=policy.transactions - state.reserved if policy else None,
        )

    def leave(
        self,
        manifest: RegistryManifest,
        decision: QuotaDecision,
        result: RegistrationToolResult | None,
    ) -> QuotaDecision:
        if not decision.reserved_transactions:
            return decision
        state = self._registries[manifest.registry_id]
        policy = _VERIFIED_QUOTAS[manifest.registry_id]
        data = result.data if result is not None else None
        retry = data.retry_after_seconds if data else None
        status = data.http_status if data else None
        if status in {401, 403} or (data is not None and data.outcome == "access_denied"):
            state.stop = "registry_access_denied"
        elif status == 429 and retry is None:
            state.stop = "registry_backoff_unknown"
        elif data is None or data.outcome == "transport_error" and status is None:
            state.stop = "registry_dispatch_unresolved"
        cooldown = max(manifest.minimum_interval, policy.minimum_interval, retry or 0)
        state.next_allowed = self._clock() + cooldown
        state.active = False
        return decision.model_copy(update={"response_status": status, "cooldown_seconds": cooldown})
