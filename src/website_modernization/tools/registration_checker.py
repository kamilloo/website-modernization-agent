from collections.abc import Callable
from concurrent.futures import CancelledError
from datetime import UTC, datetime
from re import fullmatch
from time import monotonic
from typing import Literal
from uuid import UUID, uuid4

import idna
from pydantic import JsonValue

from ..models.evidence import Evidence, EvidenceType, VerificationStatus
from ..models.http import REDIRECT_CODES
from ..models.registration import (
    ACTIONS,
    MAX_REGISTRATION_OUTPUT,
    Action,
    LookupOutcome,
    RegistrationEvent,
    RegistrationRequest,
    RegistrationResult,
    RegistrationToolResult,
    RegistryHop,
    expiry_facts,
    hop_details,
    reported_facts,
    transport_facts,
)
from ..models.tool import ToolStatus
from ..models.web import ProbeStatus
from ..network import registry
from ..network.budget import Budget
from ..network.http import InvalidResponse
from ..network.policy import checked_hostname
from ..network.resolver import DnspythonResolver, Resolver
from ..network.transport import ConnectionTrace
from . import _web
from .http_checker import _problem

type Omission = Literal["registrar", "status", "nameservers", "events"]


def _name(value: object) -> str:
    if not isinstance(value, str) or not value or len(value) > 253:
        raise ValueError
    return checked_hostname(idna.encode(value, uts46=True, std3_rules=True).decode("ascii"))


def _object_name(record: dict[str, object]) -> str:
    names = {_name(record[key]) for key in ("ldhName", "unicodeName") if key in record}
    if len(names) != 1:
        raise ValueError
    return names.pop()


def _event_date(value: object) -> datetime:
    if (
        not isinstance(value, str)
        or not fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt][0-9]{2}:[0-9]{2}:[0-9]{2}"
            r"(?:\.[0-9]{1,6})?(?:[Zz]|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])",
            value,
        )
        or value.endswith("-00:00")
    ):
        raise ValueError
    return datetime.fromisoformat(value.upper()).astimezone(UTC)


def _registrar(payload: dict[str, object], omissions: list[Omission]) -> str | None:
    entities = payload.get("entities")
    if entities is None:
        return None
    if not isinstance(entities, list) or len(entities) > 128:
        omissions.append("registrar")
        return None
    # Only the formatted name of a jCard explicitly marked as an organization.
    organizations = set()
    for item in entities:
        if not isinstance(item, dict) or item.get("roles") != ["registrar"]:
            continue
        card = item.get("vcardArray")
        if not isinstance(card, list) or len(card) != 2 or card[0] != "vcard":
            continue
        properties = card[1]
        if not isinstance(properties, list) or len(properties) > 64:
            continue
        kinds = []
        names = []
        for prop in properties:
            if isinstance(prop, list) and len(prop) == 4 and prop[2] == "text":
                if prop[0] == "kind":
                    kinds.append(prop[3])
                elif prop[0] == "fn":
                    names.append(prop[3])
        if kinds != ["org"] or len(names) != 1:
            continue
        value = names[0]
        if isinstance(value, str) and 0 < len(value) <= 256:
            value = value.strip()
            if value and value.isprintable() and not any(c in value for c in "@<>/\\"):
                organizations.add(value)
    if len(organizations) > 1:
        omissions.append("registrar")
    return next(iter(organizations)) if len(organizations) == 1 else None


def _extract(payload: dict[str, object], hop: RegistryHop) -> dict[str, object]:
    omissions: list[Omission] = []
    fields: dict[str, object] = {"registrar": _registrar(payload, omissions)}
    state = payload.get("nask0_state")
    if state in ("registered", "reserved", "expired", "blocked", "delete blocked", "book blocked"):
        fields["registration_state"] = state
    elif "nask0_state" in payload:
        omissions.append("status")
    limits: tuple[tuple[Omission, int], ...] = (
        ("status", 64),
        ("nameservers", 64),
        ("events", 128),
    )
    for omission, limit in limits:
        key = omission
        if key not in payload:
            continue
        raw = payload[key]
        if not isinstance(raw, list):
            if omission not in omissions:
                omissions.append(omission)
            continue
        if len(raw) > limit and omission not in omissions:
            omissions.append(omission)
        values: list[str | RegistrationEvent] = []
        for value in raw[:limit]:
            try:
                if key == "status" and isinstance(value, str) and len(value) <= 64:
                    status = value.strip().lower()
                    if not fullmatch(r"[a-z0-9][a-z0-9 -]{0,63}", status):
                        raise ValueError
                    values.append(status)
                elif key == "nameservers" and isinstance(value, dict):
                    values.append(_object_name(value))
                elif key == "events" and isinstance(value, dict):
                    action = value.get("eventAction")
                    if not isinstance(action, str):
                        raise ValueError
                    for supported in ACTIONS:
                        if action == supported:
                            values.append(
                                RegistrationEvent(
                                    action=supported,
                                    date=_event_date(value.get("eventDate")),
                                    source=hop.origin,
                                )
                            )
                else:
                    raise ValueError
            except (ValueError, OverflowError):
                if omission not in omissions:
                    omissions.append(omission)
        fields["statuses" if key == "status" else key] = tuple(values)
    if "events" in payload:
        fields.setdefault("events", ())
        fields["event_coverage"] = (
            "partial"
            if "events" in omissions
            else "empty"
            if payload["events"] == []
            else "complete"
        )
    events = fields.get("events", ())
    assert isinstance(events, tuple)
    conflicts: list[Action] = []
    for action, field in zip(
        ACTIONS,
        ("registered_at", "last_changed_at", "expires_at"),
        strict=True,
    ):
        dates = {event.date for event in events if event.action == action}
        if len(dates) > 1:
            conflicts.append(action)
        if len(dates) == 1 and "events" not in omissions:
            date = dates.pop()
            fields[field] = date
            if action == "expiration":
                delta = date - hop.observed_at
                fields.update(
                    seconds_until_expiry=delta.days * 86400 + delta.seconds,
                    days_until_expiry=delta.days,
                    expiry_state="future" if date > hop.observed_at else "elapsed",
                )
    return fields | {"conflicts": conflicts, "omissions": omissions}


class RegistrationChecker:
    def __init__(
        self,
        resolver: Resolver | None = None,
        *,
        clock: Callable[[], float] = monotonic,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
        limiter: registry.RegistryLimiter = registry.LIMITER,
    ) -> None:
        self._resolver = resolver if resolver is not None else DnspythonResolver()
        self._clock = clock
        self._now = now
        self._limiter = limiter

    def execute(self, request: RegistrationRequest) -> RegistrationToolResult:
        start = self._clock()
        budget = Budget(start + request.timeout, self._clock)
        result = RegistrationToolResult(
            execution_id=uuid4(),
            target="[redacted]",
            status=ToolStatus.FAILED,
            started_at=self._now(),
            duration_ms=0,
        )
        try:
            plan = _web.plan(request, self._resolver, budget)
            result.target = plan.hostname
            manifest = registry.load_manifest()
            common = {
                "hostname": plan.hostname,
                "registrable_domain": plan.domain,
                "t01_execution_id": plan.t01_id,
                "resolver": plan.resolver,
                "manifest_version": manifest.version,
                "manifest_sha256": registry.MANIFEST_SHA256,
            }
            if not manifest.supports(plan.domain):
                result.status = ToolStatus.SKIPPED
                fields: dict[str, object] = {
                    "outcome": "unsupported",
                    "error": _web.error("unsupported_registry"),
                }
            else:
                fields = {"registry_id": manifest.registry_id, "source_origin": manifest.origin}
                if manifest.access != "approved":
                    result.status = ToolStatus.BLOCKED
                    fields.update(outcome="blocked", error=_web.error("registry_access_unverified"))
                else:
                    result.status, lookup = self._lookup(plan, manifest, budget)
                    fields.update(lookup)
            try:
                result.data = _web.construct(RegistrationResult, **common, **fields)
            except CancelledError:
                raise
            except Exception:
                # Preserve the transport prefix even if the extracted summary cannot be built.
                fields = {
                    key: fields[key]
                    for key in (
                        "registry_id",
                        "source_origin",
                        "hops",
                        "http_status",
                        "observed_at",
                    )
                    if key in fields
                }
                if not fields.get("hops"):
                    raise
                result.status = ToolStatus.PARTIAL
                result.data = RegistrationResult.model_validate(
                    common
                    | fields
                    | {
                        "outcome": "transport_error",
                        "error": _web.error("registration_construction_failed"),
                    }
                )
            if result.data.error:
                result.errors.append(result.data.error)
            self._evidence(result.data, result)
        except CancelledError:
            raise
        except Exception as exc:
            _web.rejected(result, exc)
        result.duration_ms = _web.elapsed(budget, start)
        if result.serialized_size() > MAX_REGISTRATION_OUTPUT:
            _web.construction_problem(result, "output_limit")
            while result.evidence and result.serialized_size() > MAX_REGISTRATION_OUTPUT:
                # Inferences are appended after their supporting observations.
                result.evidence.pop()
        return _web.seal_assessment(result, MAX_REGISTRATION_OUTPUT)

    def _lookup(
        self, plan: _web.Plan, manifest: registry.RegistryManifest, budget: Budget
    ) -> tuple[ToolStatus, dict[str, object]]:
        if not self._limiter.acquire(manifest, budget):
            return ToolStatus.FAILED, {
                "outcome": "rate_limited",
                "error": _web.error("registry_rate_limited", retryable=True),
            }
        hops: list[RegistryHop] = []
        cooldown = None
        try:
            url = manifest.lookup_url(plan.domain)
            visited = {url}
            for index in range(4):
                hop_budget = budget.limit(10)
                trace = ConnectionTrace()
                code = None
                observed = self._now()
                redirect = None
                payload = None

                def observe(status: int) -> None:
                    nonlocal code, observed
                    code, observed = status, self._now()

                try:
                    code, headers, locations, payload = registry.exchange(
                        plan.transport, manifest, plan.domain, url, hop_budget, trace, observe
                    )
                    if code in REDIRECT_CODES:
                        following = manifest.redirect_url(plan.domain, locations, url)
                        redirect = (
                            "denied"
                            if following is None
                            else "loop"
                            if following in visited
                            else "limit"
                            if index == 3
                            else "followed"
                        )
                    else:
                        following = None
                    if code == 429:
                        cooldown = registry.retry_after(headers, observed)
                    failure = None
                except CancelledError:
                    raise
                except Exception as exc:
                    following = None
                    failure = exc
                try:
                    hop = _web.construct(
                        RegistryHop,
                        hop_id=uuid4(),
                        origin="https://" + url[8:].partition("/")[0],
                        observed_at=observed,
                        status_code=code,
                        peer=trace.peer,
                        tls_verified=trace.handshake_completed,
                        trust_store_version=trace.trust_store_version,
                        trust_store_sha256=trace.trust_store_sha256,
                        redirect=redirect,
                    )
                except CancelledError:
                    raise
                except Exception:
                    last = hops[-1] if hops else None
                    return (ToolStatus.PARTIAL if last else ToolStatus.FAILED), {
                        "hops": hops,
                        "http_status": last.status_code if last else None,
                        "observed_at": last.observed_at if last else None,
                        "outcome": "transport_error",
                        "error": _web.error("registry_hop_construction_failed"),
                    }
                hops.append(hop)
                if redirect == "followed" and following is not None:
                    visited.add(following)
                    url = following
                    continue
                common: dict[str, object] = {
                    "hops": hops,
                    "http_status": code,
                    "observed_at": observed,
                }
                try:
                    if failure:
                        raise failure
                    status, fields = self._interpret(hop, plan.domain, payload, cooldown)
                    hop_budget.require_remaining()
                    return status, common | fields
                except CancelledError:
                    raise
                except Exception as exc:
                    state, error = _problem(exc)
                    statuses: dict[ProbeStatus, tuple[ToolStatus, LookupOutcome]] = {
                        ProbeStatus.TIMEOUT: (ToolStatus.TIMEOUT, "timeout"),
                        ProbeStatus.BLOCKED: (ToolStatus.BLOCKED, "blocked"),
                        ProbeStatus.INVALID_RESPONSE: (ToolStatus.FAILED, "invalid_response"),
                        ProbeStatus.LIMIT_EXCEEDED: (ToolStatus.FAILED, "invalid_response"),
                    }
                    status, outcome = statuses.get(state, (ToolStatus.FAILED, "transport_error"))
                    return status, common | {"outcome": outcome, "error": error}
            raise AssertionError("Registry redirect loop exhausted.")
        finally:
            self._limiter.release(manifest, budget, cooldown)

    @staticmethod
    def _interpret(
        hop: RegistryHop, domain: str, payload: dict[str, object] | None, cooldown: int | None
    ) -> tuple[ToolStatus, dict[str, object]]:
        code = hop.status_code
        if hop.redirect is not None:
            return ToolStatus.BLOCKED, {
                "outcome": "blocked",
                "error": _web.error("registry_redirect_denied"),
            }
        if code == 429:
            return ToolStatus.FAILED, {
                "outcome": "rate_limited",
                "retry_after_seconds": cooldown,
                "error": _web.error("registry_rate_limited", retryable=True),
            }
        if code in {401, 403}:
            return ToolStatus.FAILED, {
                "outcome": "access_denied",
                "error": _web.error("registry_access_denied"),
            }
        if (
            code == 404
            and payload
            and type(payload.get("errorCode")) is int
            and payload["errorCode"] == 404
        ):
            if {"ldhName", "unicodeName"} & payload.keys():
                try:
                    if _object_name(payload) != domain:
                        raise ValueError
                except ValueError:
                    raise InvalidResponse from None
            return ToolStatus.SUCCESS, {"outcome": "not_found", "object_existence": "not_found"}
        if code != 200:
            return ToolStatus.FAILED, {
                "outcome": "inconclusive",
                "error": _web.error("registry_inconclusive"),
            }
        if payload is None or payload.get("objectClassName") != "domain" or "errorCode" in payload:
            raise InvalidResponse
        try:
            if _object_name(payload) != domain:
                raise ValueError
        except ValueError:
            raise InvalidResponse from None
        fields = _extract(payload, hop)
        status = (
            ToolStatus.PARTIAL if fields["conflicts"] or fields["omissions"] else ToolStatus.SUCCESS
        )
        return status, fields | {"outcome": "found", "object_existence": "present"}

    @staticmethod
    def _evidence(data: RegistrationResult, result: RegistrationToolResult) -> None:
        if not data.hops:
            return

        def add(
            hop: RegistryHop,
            attribute: str,
            value: JsonValue,
            kind: EvidenceType,
            support: list[UUID] | None = None,
        ) -> Evidence | None:
            verification = VerificationStatus.UNVERIFIED
            if attribute == "events" and data.conflicts:
                verification = VerificationStatus.CONFLICTING
            if attribute == "tls_verified" and value is True:
                verification = VerificationStatus.VERIFIED
            try:
                item = _web.construct(
                    Evidence,
                    evidence_id=uuid4(),
                    subject=data.registrable_domain,
                    attribute=attribute,
                    value=value,
                    evidence_type=kind,
                    source="T05" if support else hop.origin,
                    observed_at=hop.observed_at,
                    verification_status=verification,
                    details=hop_details(data, hop),
                    supporting_evidence_ids=support or [],
                )
            except CancelledError:
                raise
            except Exception:
                _web.construction_problem(result, "registry_evidence_construction_failed")
                return None
            result.evidence.append(item)
            return item

        last = data.hops[-1]
        status = None
        for hop in data.hops:
            for attribute, value in transport_facts(hop).items():
                if value is not None:
                    item = add(hop, attribute, value, EvidenceType.OBSERVED)
                    if hop == last and attribute == "http_status":
                        status = item
        expires = None
        for attribute, value in reported_facts(data).items():
            item = add(
                hop=last,
                attribute=attribute,
                value=value,
                kind=EvidenceType.UNKNOWN if value is None else EvidenceType.REPORTED,
            )
            if attribute == "expires_at":
                expires = item
        if status is not None and expires is not None:
            for attribute, value in expiry_facts(data).items():
                add(
                    last,
                    attribute,
                    value,
                    EvidenceType.INFERRED,
                    [expires.evidence_id, status.evidence_id],
                )
