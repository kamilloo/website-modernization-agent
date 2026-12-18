"""Pure qualification of scoped observations produced by accepted tools."""

from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
from importlib.resources import files
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict

from ..models.evidence import EvidenceType, VerificationStatus
from ..models.http import REDIRECT_CODES, HTTPProbe, HTTPResult
from ..models.registration import RegistrationToolResult, expiry_facts, reported_facts
from ..models.technology import TechnologyToolResult
from ..models.tls import TLSResult
from ..models.web import WEB_SCHEMES, ProbeStatus, WebOrigin, web_hosts
from .contracts import (
    RULES,
    EvidenceRef,
    Outcome,
    ProcessingIssue,
    Qualification,
    RuleID,
    RuleResult,
    RunConfig,
    ScopedRule,
    State,
    ToolID,
)
from .observations import EvidenceIndex, Result, evidence_reference

RULES_SHA256 = "3c9fbde134a96f796693948fb0b22e3ab6995fe5ac23613dcf33c6870fc5dc3b"


class RuleConfig(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", frozen=True)
    version: Literal["1.2"]
    rules: tuple[RuleID, ...]
    renewal_window_seconds: Literal[2592000]
    legacy_version_policy: None
    informational_content_classifier: None
    precedence: tuple[Outcome, ...]


def load_rules() -> RuleConfig:
    raw = files(__package__).joinpath("rules-v1.2.json").read_bytes()
    if sha256(raw).hexdigest() != RULES_SHA256:
        raise ValueError("Rule manifest integrity check failed.")
    rules = RuleConfig.model_validate_json(raw)
    if rules.rules != RULES or rules.precedence != (
        "INVALID_TARGET",
        "REQUIRES_REVIEW",
        "CANDIDATE",
        "NOT_QUALIFIED",
        "INSUFFICIENT_DATA",
    ):
        raise ValueError("Unsupported rule configuration.")
    return rules


def observed(
    index: EvidenceIndex | None,
    attribute: str,
    value: object,
    subject: str,
    when: datetime,
    *,
    probe: UUID | None = None,
    observation: UUID | None = None,
    mode: str | None = None,
    kind: EvidenceType = EvidenceType.OBSERVED,
    verified: bool = False,
) -> tuple[EvidenceRef, ...]:
    if index is None or (value is None and kind != EvidenceType.UNKNOWN):
        return ()
    result = []
    for item in index.evidence:
        if (
            item.attribute != attribute
            or type(item.value) is not type(value)
            or item.value != value
            or item.subject != subject
            or item.observed_at != when
            or item.evidence_type != kind
            or (verified and item.verification_status != VerificationStatus.VERIFIED)
            or (probe is not None and item.details.get("probe_id") != str(probe))
            or (
                observation is not None
                and item.details.get("attempt_id" if mode else "hop_id") != str(observation)
            )
            or (mode is not None and item.details.get("mode") != mode)
        ):
            continue
        result.append(evidence_reference(index.execution_id, item))
    return tuple(result) if len(result) == 1 else ()


def scoped(
    host: str | None,
    reason: str,
    evidence: tuple[EvidenceRef, ...] = (),
    *,
    state: State = "unknown",
    review: bool = False,
    opportunity: str | None = None,
    origin: str | None = None,
) -> ScopedRule:
    return ScopedRule(
        scope=host,
        origin=origin,
        state=state,
        reason=reason,
        evidence=tuple({(item.execution_id, item.evidence_id): item for item in evidence}.values()),
        missing=(reason,) if state == "unknown" and not evidence else (),
        review=review,
        opportunity=opportunity,
    )


def successful(code: int | None) -> bool:
    return code is not None and 200 <= code < 300 and code != 204


def host_of(origin: str) -> str:
    return origin.split("://", 1)[1]


def status_refs(index: EvidenceIndex | None, probe: HTTPProbe) -> tuple[EvidenceRef, ...]:
    if not probe.hops:
        return ()
    hop = probe.hops[-1]
    return observed(
        index,
        "http.status_code",
        hop.status_code,
        hop.origin,
        hop.observed_at,
        probe=probe.probe_id,
        observation=hop.hop_id,
    )


def chain_refs(index: EvidenceIndex | None, probe: HTTPProbe) -> tuple[EvidenceRef, ...]:
    if not probe.hops:
        return ()
    last = probe.hops[-1]
    refs = status_refs(index, probe)
    if not refs:
        return ()
    if len(probe.hops) == 1:
        return refs
    for hop in probe.hops[:-1]:
        redirect = observed(
            index,
            "http.redirect_target",
            hop.redirect_target,
            hop.origin,
            hop.observed_at,
            probe=probe.probe_id,
            observation=hop.hop_id,
        )
        code = observed(
            index,
            "http.status_code",
            hop.status_code,
            hop.origin,
            hop.observed_at,
            probe=probe.probe_id,
            observation=hop.hop_id,
        )
        if not (redirect and code):
            return ()
        refs += redirect + code
    summary = observed(
        index,
        "http.redirect_outcome",
        probe.redirect_outcome,
        probe.initial_origin,
        last.observed_at,
        probe=probe.probe_id,
        observation=last.hop_id,
        kind=EvidenceType.INFERRED,
    )
    return refs + summary if summary else ()


def planned_chain_refs(
    index: EvidenceIndex | None, probe: HTTPProbe, origins: frozenset[WebOrigin]
) -> tuple[EvidenceRef, ...]:
    """Resolve the actual path and trust of a followed, in-plan terminal response."""
    if index is None or not probe.hops:
        return ()
    last = probe.hops[-1]
    if (
        probe.initial_origin not in origins
        or probe.initial_origin != f"{probe.scheme}://{probe.hostname}"
        or probe.hops[0].origin != probe.initial_origin
        or probe.redirect_outcome != ("followed" if len(probe.hops) > 1 else "not_redirected")
        or probe.downgrade is not (False if len(probe.hops) > 1 else None)
        or (probe.final_origin, probe.final_status_code) != (last.origin, last.status_code)
        or last.redirect_target is not None
        or last.status_code is None
        or last.status_code in REDIRECT_CODES
        or len({hop.url_id for hop in probe.hops}) != len(probe.hops)
        or any(hop.origin not in origins for hop in probe.hops)
    ):
        return ()
    for hop, following in zip(probe.hops, probe.hops[1:]):
        if (
            hop.status_code not in REDIRECT_CODES
            or hop.redirect_target != following.origin
            or hop.error is not None
            or (hop.origin.startswith("https:") and following.origin.startswith("http:"))
        ):
            return ()
    path = chain_refs(index, probe)
    if not path:
        return ()
    if len(probe.hops) > 1:
        summary = next(item for item in index.evidence if item.evidence_id == path[-1].evidence_id)
        if set(summary.supporting_evidence_ids) != {ref.evidence_id for ref in path[:-1]}:
            return ()
    for hop in probe.hops:
        if hop.origin.startswith("https:"):
            trust = observed(
                index,
                "http.tls_verified",
                True,
                hop.origin,
                hop.observed_at,
                probe=probe.probe_id,
                observation=hop.hop_id,
                verified=True,
            )
            if hop.tls_verified is not True or not trust:
                return ()
            path += trust
    return path


def secure_completion_refs(
    index: EvidenceIndex | None, probe: HTTPProbe, origins: frozenset[WebOrigin]
) -> tuple[EvidenceRef, ...]:
    if (
        probe.status != ProbeStatus.COMPLETE
        or not successful(probe.final_status_code)
        or not probe.final_origin
        or not probe.final_origin.startswith("https:")
    ):
        return ()
    return planned_chain_refs(index, probe, origins)


@dataclass(frozen=True)
class WebObservations:
    http: HTTPResult | None
    tls: TLSResult | None
    http_evidence: EvidenceIndex | None
    tls_evidence: EvidenceIndex | None

    def assess(
        self,
        host: str,
        reviews: list[tuple[RuleID, ScopedRule]] | None = None,
        *,
        completions: dict[UUID, tuple[EvidenceRef, ...]] | None = None,
    ) -> dict[RuleID, ScopedRule]:
        probes = tuple(p for p in self.http.probes if p.hostname == host) if self.http else ()
        plain = next((p for p in probes if p.scheme == "http"), None)
        secure = next((p for p in probes if p.scheme == "https"), None)
        tls = next((p for p in self.tls.probes if p.hostname == host), None) if self.tls else None
        verified = tls.verified_attempt if tls else None
        passed: tuple[EvidenceRef, ...] = ()
        rejected: tuple[EvidenceRef, ...] = ()
        diagnostic: tuple[EvidenceRef, ...] = ()
        tls_rejection: tuple[EvidenceRef, ...] = ()
        if tls and verified:
            trust = observed(
                self.tls_evidence,
                "tls.verification_passed",
                verified.verification_passed,
                host,
                verified.observed_at,
                probe=tls.probe_id,
                observation=verified.attempt_id,
                mode="verified",
                verified=verified.verification_passed is True,
            )
            if verified.verification_passed is True:
                passed = trust
            if verified.verification_passed is False and trust:
                tls_rejection = trust
                reason = observed(
                    self.tls_evidence,
                    "tls.verify_reason",
                    verified.verify_reason,
                    host,
                    verified.observed_at,
                    probe=tls.probe_id,
                    observation=verified.attempt_id,
                    mode="verified",
                )
                rejected = trust + reason if reason else ()
        if tls and (attempt := tls.diagnostic_attempt) and attempt.certificate:
            if attempt.certificate.is_expired:
                diagnostic = observed(
                    self.tls_evidence,
                    "tls.certificate.expired",
                    True,
                    host,
                    attempt.observed_at,
                    probe=tls.probe_id,
                    observation=attempt.attempt_id,
                    mode="diagnostic",
                    kind=EvidenceType.INFERRED,
                )
        working_http: tuple[EvidenceRef, ...] = ()
        if plain and successful(plain.final_status_code):
            if all(hop.origin == plain.initial_origin for hop in plain.hops) and (
                len(plain.hops) == 1 or plain.status == ProbeStatus.COMPLETE
            ):
                working_http = chain_refs(self.http_evidence, plain)
        # Include verified redirect connections and connections from another planned probe.
        # A chain that leaves the plan cannot establish trust for an in-scope hostname.
        planned = (
            frozenset(web_hosts(self.http.hostname, self.http.registrable_domain))
            if self.http
            else frozenset()
        )
        http_observations: dict[bool, list[EvidenceRef]] = {True: [], False: []}
        if self.http:
            for probe in self.http.probes:
                for hop in probe.hops:
                    if host_of(hop.origin) not in planned:
                        break
                    if hop.origin != "https://" + host or hop.tls_verified is None:
                        continue
                    http_observations[hop.tls_verified].extend(
                        observed(
                            self.http_evidence,
                            "http.tls_verified",
                            hop.tls_verified,
                            hop.origin,
                            hop.observed_at,
                            probe=probe.probe_id,
                            observation=hop.hop_id,
                            verified=hop.tls_verified,
                        )
                    )
        http_trust = tuple(http_observations[True])
        contradicted = bool((passed or http_trust) and (tls_rejection or http_observations[False]))
        if contradicted and reviews is not None:
            reviews.append(
                (
                    "R02",
                    scoped(
                        host,
                        "contradictory_certificate_observations",
                        passed + tls_rejection + http_trust + tuple(http_observations[False]),
                        review=True,
                    ),
                )
            )
        r01 = scoped(host, "https_availability_unresolved")
        r02 = scoped(host, "verified_certificate_outcome_unavailable")
        if working_http and rejected and not contradicted:
            r01 = scoped(
                host,
                "http_works_certificate_rejected",
                working_http + rejected,
                state="matched",
                opportunity="https_remediation",
            )
        elif passed or http_trust:
            r01 = scoped(host, "verified_https_observed", passed + http_trust, state="not_matched")
        elif working_http and secure and tls and verified and secure.hops:
            hop = secure.hops[-1]
            transport_codes = {"transport_error", "tls_protocol_error"}
            if (
                hop.origin == secure.initial_origin
                and hop.peer
                and verified.peer
                and hop.status_code is None
                and secure.error
                and verified.error
                and secure.error.code in transport_codes
                and verified.error.code in transport_codes
            ):
                http_failure = observed(
                    self.http_evidence,
                    "http.duration_ms",
                    hop.duration_ms,
                    hop.origin,
                    hop.observed_at,
                    probe=secure.probe_id,
                    observation=hop.hop_id,
                )
                handshake = verified.tls_handshake_completed
                tls_failure = observed(
                    self.tls_evidence,
                    "tls.handshake_completed",
                    handshake,
                    host,
                    verified.observed_at,
                    probe=tls.probe_id,
                    observation=verified.attempt_id,
                    mode="verified",
                    kind=EvidenceType.UNKNOWN if handshake is None else EvidenceType.OBSERVED,
                )
                if http_failure and tls_failure:
                    r01 = scoped(
                        host,
                        "corroborated_transport_failure_review",
                        working_http + http_failure + tls_failure,
                        review=True,
                    )
        if rejected:
            r02 = scoped(
                host,
                "verified_certificate_rejected",
                rejected,
                state="matched",
                opportunity="certificate_remediation",
            )
        elif passed:
            r02 = scoped(host, "verified_certificate_passed", passed, state="not_matched")
        elif diagnostic:
            r02 = scoped(host, "expired_diagnostic_leaf", diagnostic, review=True)
        r03 = scoped(host, "redirect_outcome_unresolved")
        if working_http:
            r03 = scoped(
                host,
                "http_only_success",
                working_http,
                state="matched",
                opportunity="https_redirect_configuration",
            )
        elif plain and completions and (redirect := completions[plain.probe_id]):
            cross_host = any(host_of(hop.origin) != host for hop in plain.hops)
            r03 = scoped(
                host,
                "verified_canonical_https_redirect" if cross_host else "verified_https_redirect",
                redirect,
                state="not_matched",
                origin=plain.initial_origin if cross_host else None,
            )
        if reviews is not None:
            for probe in probes:
                if probe.downgrade:
                    reviews.append(
                        (
                            "R03",
                            scoped(
                                host,
                                "redirect_downgrade",
                                chain_refs(self.http_evidence, probe),
                                review=True,
                            ),
                        )
                    )
        errors = tuple(
            ref
            for probe in probes
            if probe.final_origin
            and host_of(probe.final_origin) == host
            and probe.final_status_code
            and probe.final_status_code >= 500
            and all(host_of(hop.origin) == host for hop in probe.hops)
            for ref in status_refs(self.http_evidence, probe)
        )
        success = tuple(status_refs(self.http_evidence, p) for p in probes)
        if errors:
            r05 = scoped(
                host, "observed_5xx_recheck_required", errors, state="matched", review=True
            )
        elif (
            len(probes) == 2
            and all(success)
            and all(
                p.final_origin
                and host_of(p.final_origin) == host
                and successful(p.final_status_code)
                for p in probes
            )
        ):
            r05 = scoped(
                host, "successful_planned_responses", sum(success, ()), state="not_matched"
            )
        else:
            r05 = scoped(host, "server_status_coverage_incomplete")
        return {"R01": r01, "R02": r02, "R03": r03, "R05": r05}


def registration_rule(result: Result | None, host: str, rules: RuleConfig) -> ScopedRule:
    if not isinstance(result, RegistrationToolResult) or (data := result.data) is None:
        return scoped(host, "registry_observation_unavailable")
    if data.outcome != "found" or not data.hops or data.observed_at is None:
        reason = "registry_" + data.outcome
        if data.outcome == "blocked" and data.error:
            reason = data.error.code
        return scoped(host, reason)
    last = data.hops[-1]
    index = EvidenceIndex.from_result(result)
    if data.registration_state in {
        "reserved",
        "expired",
        "blocked",
        "delete blocked",
        "book blocked",
    }:
        # Lifecycle is a typed interpretation of the reported object and its status values.
        refs = observed(
            index,
            "registration_state",
            data.registration_state,
            data.registrable_domain,
            last.observed_at,
            observation=last.hop_id,
            kind=EvidenceType.REPORTED,
        )
        return scoped(host, "registry_lifecycle_review", refs, review=True)
    if (
        data.event_coverage != "complete"
        or data.conflicts
        or data.expires_at is None
        or data.object_existence != "present"
        or data.registration_state != "registered"
    ):
        return scoped(host, "registry_expiry_unresolved")
    expiry = observed(
        index,
        "expires_at",
        reported_facts(data)["expires_at"],
        data.registrable_domain,
        last.observed_at,
        observation=last.hop_id,
        kind=EvidenceType.REPORTED,
    )
    lifetime = tuple(
        observed(
            index,
            key,
            value,
            data.registrable_domain,
            last.observed_at,
            observation=last.hop_id,
            kind=EvidenceType.INFERRED,
        )
        for key, value in expiry_facts(data).items()
    )
    if not expiry or not lifetime or not all(lifetime) or data.seconds_until_expiry is None:
        return scoped(host, "registry_expiry_evidence_unavailable")
    refs = expiry + sum(lifetime, ())
    seconds = (data.expires_at - data.observed_at).total_seconds()
    if seconds <= 0:
        return scoped(host, "registry_expiry_elapsed", refs, review=True)
    if seconds <= rules.renewal_window_seconds:
        return scoped(
            host,
            "registry_expiry_within_window",
            refs,
            state="matched",
            opportunity="registration_renewal_consultation",
        )
    return scoped(host, "registry_expiry_beyond_window", refs, state="not_matched")


def technology_rules(
    result: Result | None, http: HTTPResult | None, hosts: tuple[str, ...]
) -> tuple[tuple[ScopedRule, ...], tuple[ScopedRule, ...], bool]:
    if not isinstance(result, TechnologyToolResult) or result.data is None or http is None:
        return (
            (scoped(None, "informational_classifier_unavailable"),),
            (scoped(None, "complexity_observation_unavailable"),),
            False,
        )
    data = result.data
    source = {item.artifact_id: item for item in http.artifacts}
    probes = {probe.probe_id: probe for probe in http.probes}
    eligible = {
        str(artifact.artifact_id): artifact
        for artifact in http.artifacts
        if (probe := probes.get(artifact.probe_id)) is not None
        and probe.initial_origin == artifact.requested_origin
        and probe.final_origin == artifact.final_origin
        and probe.hops
        and probe.hops[-1].hop_id == artifact.hop_id
        and all(host_of(hop.origin) in hosts for hop in probe.hops)
        and probe.redirect_outcome in {"followed", "not_redirected"}
    }
    complete = {
        item.artifact_id
        for item in data.artifacts
        if item.state == "analyzed"
        and item.artifact_id in source
        and source[item.artifact_id].complete
        and str(item.artifact_id) in eligible
        and source[item.artifact_id].final_origin == item.origin
    }
    index = {item.evidence_id: item for item in result.evidence}
    static = []
    complexity = []
    for finding in (*data.findings, *data.feature_signals):
        item = index[finding.evidence_id]
        supports = [index[identifier] for identifier in finding.observation_ids]
        if finding.confidence == "low" or not supports:
            continue
        if not all(
            isinstance(artifact_id := support.details.get("artifact_id"), str)
            and artifact_id in eligible
            and eligible[artifact_id].final_origin == finding.origin
            for support in supports
        ):
            continue
        host = host_of(finding.origin)
        # The validated finding links all marker IDs, which remain in the T06 envelope.
        refs = (evidence_reference(result.execution_id, item),)
        if finding.category == "static_generator" and any(
            str(identifier) == support.details.get("artifact_id")
            for identifier in complete
            for support in supports
        ):
            static.append(
                scoped(
                    host,
                    "static_indicator_informational_content_unknown",
                    refs,
                    review=True,
                    origin=finding.origin,
                )
            )
        if finding.category == "ecommerce" or finding.technology_id in {"payment", "booking"}:
            complexity.append(
                scoped(
                    host,
                    "functional_dependency_indicator",
                    refs,
                    state="matched",
                    review=True,
                    origin=finding.origin,
                )
            )
        elif finding.technology_id == "form":
            complexity.append(
                scoped(host, "form_dependency_question", refs, review=True, origin=finding.origin)
            )
    analyzed = (
        bool(complete)
        and {item.artifact_id for item in data.artifacts} == source.keys()
        and all(item.state == "analyzed" for item in data.artifacts)
        and not http.artifacts_omitted
    )
    return (
        tuple(static) or (scoped(None, "informational_classifier_unavailable"),),
        tuple(complexity) or (scoped(None, "complexity_unresolved"),),
        analyzed,
    )


def evaluate(
    run_id: UUID,
    audit_id: UUID,
    config: RunConfig,
    evaluated_at: datetime,
    identity: Literal["valid", "invalid", "unresolved"],
    host: str | None,
    domain: str | None,
    results: dict[ToolID, Result],
    rules: RuleConfig,
    registry_policy_reason: str | None = None,
) -> Qualification:
    if config.rules_sha256 != RULES_SHA256 or rules.version != config.rules_version:
        raise ValueError("Unsupported pinned qualification rules.")
    scopes: dict[RuleID, tuple[ScopedRule, ...]] = {}
    limitations = [
        "legacy_version_policy_unavailable",
        "informational_classifier_unavailable",
        "technical_observations_only",
        "absence_of_detection_is_not_absence",
    ]
    outcome: Outcome = "INSUFFICIENT_DATA"
    if identity != "valid":
        state: State = "not_applicable" if identity == "invalid" else "unknown"
        scopes = {rule: (scoped(None, "identity_" + identity, state=state),) for rule in RULES}
        if identity == "invalid":
            outcome = "INVALID_TARGET"
    else:
        assert host is not None and domain is not None
        http_result, tls_result = results.get("T03"), results.get("T04")
        http = (
            http_result.data if http_result and isinstance(http_result.data, HTTPResult) else None
        )
        tls = tls_result.data if tls_result and isinstance(tls_result.data, TLSResult) else None
        hosts = web_hosts(host, domain)
        plan = tuple(f"{name}://{hostname}" for hostname in hosts for name in WEB_SCHEMES)
        origins: frozenset[WebOrigin] = frozenset(plan)
        if http and (
            (http.hostname, http.registrable_domain) != (host, domain)
            or tuple(p.initial_origin for p in http.probes) != plan
        ):
            http = None
        if tls and (
            (tls.hostname, tls.registrable_domain) != (host, domain)
            or tuple(p.hostname for p in tls.probes) != hosts
        ):
            tls = None
        web = WebObservations(
            http, tls, EvidenceIndex.from_result(http_result), EvidenceIndex.from_result(tls_result)
        )
        completions = (
            {
                probe.probe_id: secure_completion_refs(web.http_evidence, probe, origins)
                for probe in http.probes
            }
            if http
            else {}
        )
        reviews: list[tuple[RuleID, ScopedRule]] = []
        per_host = [web.assess(name, reviews, completions=completions) for name in hosts]
        for rule in RULES:
            scopes[rule] = tuple(item[rule] for item in per_host if rule in item)
        for rule, review in reviews:
            scopes[rule] += (review,)
        external = []
        if http:
            for probe in http.probes:
                if (
                    probe.final_origin
                    and probe.final_status_code
                    and probe.final_status_code >= 500
                    and any(
                        hop.origin not in {f"http://{probe.hostname}", f"https://{probe.hostname}"}
                        for hop in probe.hops
                    )
                    and (refs := planned_chain_refs(web.http_evidence, probe, origins))
                ):
                    scopes["R05"] += (
                        scoped(
                            host_of(probe.final_origin),
                            "observed_canonical_terminal_5xx_recheck_required",
                            refs,
                            state="matched",
                            review=True,
                            origin=probe.final_origin,
                        ),
                    )
                for hop in probe.hops:
                    if hop.redirect_target and host_of(hop.redirect_target) not in hosts:
                        refs = observed(
                            web.http_evidence,
                            "http.redirect_target",
                            hop.redirect_target,
                            hop.origin,
                            hop.observed_at,
                            probe=probe.probe_id,
                            observation=hop.hop_id,
                        )
                        external.append(
                            scoped(
                                probe.hostname, "external_redirect_attribution", refs, review=True
                            )
                        )
        scopes["R03"] += tuple(external)
        scopes["R04"] = (scoped(host, "legacy_version_policy_unavailable"),)
        r06 = registration_rule(results.get("T05"), host, rules)
        if "T05" not in results and registry_policy_reason:
            r06 = scoped(host, registry_policy_reason)
        scopes["R06"] = (r06,)
        registry_coverage = r06.state != "unknown" or r06.reason in {
            "registry_unsupported",
            "registry_expiry_unresolved",
            "registry_not_found",
            "registry_access_unverified",
            "registry_quota_unverified",
            "unsupported_registry",
        }
        scopes["R07"], scopes["R08"], analyzed = technology_rules(results.get("T06"), http, hosts)
        if scopes["R06"][0].state == "unknown":
            limitations.append(scopes["R06"][0].reason)
        if any(item.review for items in scopes.values() for item in items):
            outcome = "REQUIRES_REVIEW"
        elif any(
            item.state == "matched" and item.opportunity
            for items in scopes.values()
            for item in items
        ):
            outcome = "CANDIDATE"
        elif (
            http
            and tls
            and http.inventory_complete
            and tls.inventory_complete
            and analyzed
            and registry_coverage
            and all(
                item[rule].state == "not_matched"
                for item in per_host
                for rule in ("R01", "R02", "R03")
            )
            and not any(p.final_status_code and p.final_status_code >= 500 for p in http.probes)
            and all(completions.values())
        ):
            outcome = "NOT_QUALIFIED"
    ordered = []
    for rule in RULES:
        items = scopes[rule]
        state = next(
            (
                value
                for value in ("matched", "unknown", "not_matched")
                if any(item.state == value for item in items)
            ),
            "not_applicable",
        )
        ordered.append(RuleResult(rule_id=rule, state=state, scoped=items))
    return Qualification(
        run_id=run_id,
        audit_id=audit_id,
        config_sha256=config.config_sha256,
        rules_sha256=config.rules_sha256,
        evaluated_at=evaluated_at,
        status=outcome,
        rules=tuple(ordered),
        limitations=tuple(limitations),
    )


def incomplete_qualification(
    run_id: UUID,
    audit_id: UUID,
    config: RunConfig,
    evaluated_at: datetime,
    identity: Literal["valid", "invalid", "unresolved"],
    host: str | None,
    reason: ProcessingIssue,
) -> Qualification:
    state: State = "not_applicable" if identity == "invalid" else "unknown"
    return Qualification.model_validate(
        {
            "run_id": run_id,
            "audit_id": audit_id,
            "config_sha256": config.config_sha256,
            "rules_sha256": config.rules_sha256,
            "evaluated_at": evaluated_at,
            "status": "INVALID_TARGET" if identity == "invalid" else "INSUFFICIENT_DATA",
            "rules": tuple(
                RuleResult(rule_id=rule, state=state, scoped=(scoped(host, reason, state=state),))
                for rule in RULES
            ),
            "limitations": (reason, "original_tool_results_retained"),
        }
    )
