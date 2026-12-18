"""Process-local authorization for a fresh, numeric-only destination dial."""

from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Protocol
from uuid import UUID, uuid4
from weakref import WeakSet

from ..models.dns import AddressData, QueryStatus, RecordType
from ..models.domain import WebScheme
from .budget import Budget
from .pilot import PilotStop, active
from .policy import (
    CONFIG_VERSION,
    POLICY_VERSION,
    QUERY_TIMEOUT,
    ResolverConfig,
    address_disposition,
    checked_hostname,
    numeric_ip,
    require_resolver,
)
from .resolver import Question, Resolver


@dataclass(frozen=True)
class Destination:
    hostname: str
    scheme: WebScheme
    port: int

    def __post_init__(self) -> None:
        checked_hostname(self.hostname)
        if (self.scheme, self.port) not in {("http", 80), ("https", 443)}:
            raise ValueError("Unsupported destination scheme or port.")


@dataclass(frozen=True, eq=False, slots=True, weakref_slot=True)
class ResolutionProof:
    destination: Destination
    addresses: tuple[str, ...]
    resolver: ResolverConfig
    queried_at: datetime
    expires_at: datetime
    resolution_id: UUID
    query_ids: tuple[UUID, UUID]
    policy_version: str
    config_version: str
    _deadline: float
    _clock: Callable[[], float]


class PeerConnection(Protocol):
    def peer(self) -> tuple[str, int]: ...

    def close(self) -> None: ...


class NumericDialer[ConnectionT: PeerConnection](Protocol):
    def __call__(self, address: str, port: int, timeout: float, /) -> ConnectionT: ...


class DestinationDenied(ValueError):
    """Resolution or peer identity did not satisfy destination policy."""


def attest_peer(
    read_peer: Callable[[], tuple[str, int]], address: str, port: int, *, tls: bool = False
) -> None:
    try:
        actual, actual_port = read_peer()
        if (
            address_disposition(actual) != "permitted"
            or numeric_ip(actual) != numeric_ip(address)
            or actual_port != port
        ):
            raise DestinationDenied(
                "TLS peer does not match the authorized endpoint."
                if tls
                else "The actual peer does not match the authorized endpoint."
            )
    except (OSError, ValueError, TypeError):
        if active.get() is not None:
            raise PilotStop("unexpected_tls_peer" if tls else "unexpected_peer") from None
        raise


class DestinationResolutionError(ValueError):
    """The configured resolver could not complete authorization."""


class DestinationResolutionTimeout(DestinationResolutionError):
    """The resolver returned a typed timeout before an address proof was issued."""


class DestinationAuthorizer:
    def __init__(
        self, adapter: Resolver, resolver: ResolverConfig, *, allow_network: bool = False
    ) -> None:
        self._resolver = require_resolver(resolver, allow_network)
        self._adapter = adapter
        self._unused: WeakSet[ResolutionProof] = WeakSet()

    def authorize(self, destination: Destination, budget: Budget) -> ResolutionProof:
        """Resolve afresh for each connection, including every redirect."""
        checked_hostname(destination.hostname)
        require_resolver(self._resolver, True)
        started = budget.clock()
        queried_at = datetime.now(UTC)
        addresses: set[str] = set()
        ttl = 60
        first_chain: tuple[str, ...] | None = None
        query_ids = uuid4(), uuid4()
        for rrtype, query_id in zip((RecordType.A, RecordType.AAAA), query_ids, strict=True):
            query_budget = budget.limit(QUERY_TIMEOUT)
            query_budget.require_remaining()
            question = Question(query_id, destination.hostname + ".", rrtype)
            result = self._adapter.query(question, self._resolver, query_budget, allow_network=True)
            query_budget.require_remaining()
            if result.status == QueryStatus.TIMEOUT:
                raise DestinationResolutionTimeout("Destination resolution timed out.")
            if result.status in {
                QueryStatus.ADAPTER_ERROR,
                QueryStatus.TRANSPORT_ERROR,
                QueryStatus.SERVFAIL,
                QueryStatus.REFUSED,
                QueryStatus.OTHER_RCODE,
                QueryStatus.MALFORMED,
                QueryStatus.LIMIT,
            }:
                raise DestinationResolutionError("Destination resolution failed.")
            if (
                (result.query_id, result.qname, result.qtype, result.resolver)
                != (query_id, question.qname, rrtype, self._resolver)
                or not (
                    result.status == QueryStatus.ANSWER
                    or (result.status == QueryStatus.NODATA and result.negative_ttl is not None)
                )
                or (first_chain is not None and result.cname_chain != first_chain)
            ):
                raise DestinationDenied("Destination address families lack consistent DNS answers.")
            if result.negative_ttl is not None:
                ttl = min(ttl, result.negative_ttl)
            first_chain = result.cname_chain
            for name in result.cname_chain:
                try:
                    checked_hostname(name.removesuffix("."))
                except ValueError:
                    raise DestinationDenied("Destination alias was denied.") from None
            for record in result.records:
                ttl = min(ttl, record.ttl)
                if isinstance(record.payload, AddressData):
                    if address_disposition(record.payload.ip) != "permitted":
                        raise DestinationDenied(
                            "Destination resolution contains a prohibited address."
                        )
                    addresses.add(record.payload.ip)
        deadline = min(budget.deadline, started + ttl)
        if not addresses or deadline <= budget.clock():
            raise DestinationDenied("No current destination addresses can be authorized.")
        # Keep the originating monotonic clock with the proof for injected-clock tests.
        proof = ResolutionProof(
            destination,
            tuple(sorted(addresses)),
            self._resolver,
            queried_at,
            queried_at + timedelta(seconds=deadline - started),
            uuid4(),
            query_ids,
            POLICY_VERSION,
            CONFIG_VERSION,
            deadline,
            budget.clock,
        )
        self._unused.add(proof)
        return proof

    def dial[ConnectionT: PeerConnection](
        self,
        destination: Destination,
        proof: ResolutionProof,
        address: str,
        dialer: NumericDialer[ConnectionT],
        budget: Budget,
    ) -> ConnectionT:
        if (
            proof not in self._unused
            or proof.destination != destination
            or address not in proof.addresses
            or address_disposition(address) != "permitted"
        ):
            raise ValueError("Destination dial does not match an issued resolution proof.")
        try:
            self._unused.remove(proof)
        except KeyError:
            raise ValueError("Destination proof was already consumed.") from None
        lease = budget.limit(proof._deadline - proof._clock())
        connection = dialer(address, destination.port, lease.require_remaining())
        try:
            attest_peer(connection.peer, address, destination.port)
            lease.require_remaining()
            if proof._clock() >= proof._deadline:
                raise TimeoutError("Destination proof expired during the dial.")
        except PilotStop:
            with suppress(OSError):
                connection.close()
            raise
        except BaseException:
            connection.close()
            raise
        return connection
