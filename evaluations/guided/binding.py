"""Materialize scorer inputs from the reference seal and admitted native files."""

import json
from datetime import datetime

from website_modernization.evaluation import MAX_DATASET, Label, Manifest
from website_modernization.evaluation_replay import Sources, assess_verified, policy_pins

from .review import json_ready
from .scope import MAX_FACT_GAP
from .storage import digest, inventory, load, mkdir, now, read, write


def reconcile(ref, native):
    """Match using metadata first. The expected status comes from reference only."""
    row = dict(ref["label"])
    facts = {}
    diagnostics = []
    unobservable = set(row["unobservable"])
    counts = dict(selected=len(ref["statuses"]), comparable=0, missing_mapping=0, noncomparable=0)
    data = native.get("data") or {}
    hops = {
        (probe["initial_origin"], index, hop["origin"]): hop
        for probe in data.get("probes", [])
        for index, hop in enumerate(probe["hops"])
    }
    ordinals = {}
    ordinal = 0
    for evidence in native.get("evidence", []):
        if evidence["attribute"] == "http.status_code":
            ordinal += 1
            ordinals[evidence.get("details", {}).get("hop_id")] = ordinal

    def locate(record):
        # The reference journal has no initial-origin identifier for redirected hops.
        origin = record["origin"]
        if record["hop"] != 0:
            return None, "redirected hop has no unambiguous initial-origin locator"
        hop = hops.get((origin, 0, origin))
        if not hop or not hop.get("peer"):
            return None, "native hop or peer unavailable"
        gap = abs(
            (
                datetime.fromisoformat(record["observed_at"])
                - datetime.fromisoformat(hop["observed_at"])
            ).total_seconds()
        )
        if gap > MAX_FACT_GAP:
            return None, "time gap exceeds declared comparison window"
        if record["peer"] != hop["peer"].get("peer_ip"):
            return None, "different numeric peers"
        if origin.startswith("https:") and hop.get("tls_verified") is not True:
            return None, "verified HTTPS contexts differ"
        return hop, None

    for index, record in enumerate(ref["statuses"], 1):
        hop, problem = locate(record)
        if hop is None:
            unobservable.add(f"T03:http.status_code.noncomparable-{index}")
            counts["noncomparable"] += 1
            diagnostics.append(problem)
            continue
        counts["comparable"] += 1
        key = ordinals.get(hop["hop_id"])
        if key is None:
            # Replay only emits numeric ordinals. Keep this expected fact in the
            # denominator without letting it match an unrelated prediction.
            key = f"missing-{index}"
            counts["missing_mapping"] += 1
            diagnostics.append("Comparable HTTP status is missing from the native scalar mapping.")
        fact = f"T03:http.status_code.{key}"
        if fact in facts:
            raise ValueError("ambiguous reference status mapping")
        facts[fact] = record["status"]

    captures = {
        item["hop_id"]: item["sha256"] for item in data.get("artifacts", []) if item["complete"]
    }

    def same_html(root):
        if not root:
            return False
        hop, _ = locate(root)
        return bool(hop and captures.get(hop["hop_id"]) == root["sha256"])

    if row["technology_adjudicated"] and not same_html(ref["support"]):
        row["technology_unobservable"] = sorted(
            set(row["technology_unobservable"] + row["technology"] + row["technology_absent"])
        )
        row.update(technology=[], technology_absent=[], technology_adjudicated=False)
        diagnostics.append("Technology label retained in freeze; matched exact HTML unavailable.")
    if row["qualification"] is not None and (
        diagnostics or not ref["roots"] or not all(same_html(root) for root in ref["roots"])
    ):
        row["qualification"] = None
        diagnostics.append(
            "Qualification retained in freeze; comparable input context insufficient."
        )
    row.update(facts=facts, eligible=sorted(facts), unobservable=sorted(unobservable))
    return row, list(dict.fromkeys(diagnostics)), counts


def add_artifact(destination, source, expected):
    raw = read(source)
    if digest(raw) != expected:
        raise ValueError("admitted artifact changed")
    return dict(name=destination.name, **write(destination, raw))


def bind(root, cases, *, regression_sha256, holdout_conflicts=(), exclusions=None):
    exclusions = {} if exclusions is None else exclusions
    if cases.keys() & exclusions.keys():
        raise ValueError("excluded cases cannot enter scoring")
    results = {}
    for dataset in ("D02", "D03"):
        target = root / "scoring" / dataset
        mkdir(target)
        rows, sources, missing, diagnostics = [], {}, list(exclusions), {}
        outside_reasons = dict(exclusions)
        native_bytes = 0
        fact_counts = {}
        for case, intake in cases.items():
            ref = load(root / "reference" / case / "labels.json")
            fact_counts[case] = dict(
                selected=len(ref["statuses"]), outside_scorer=len(ref["statuses"])
            )
            if case in holdout_conflicts:
                diagnostics[case] = [
                    "Shared family or exact reference capture requires adjudication."
                ]
                missing.append(case)
                outside_reasons[case] = "shared family or exact reference capture"
                continue
            if not intake or not ref["family"] or not ref["strata"][dataset]:
                missing.append(case)
                outside_reasons[case] = (
                    "native intake unavailable" if not intake else "family or stratum unresolved"
                )
                continue
            run = root / "wma" / case / "intake/discovery" / intake["run_id"]
            t03, t06 = intake["t03"], intake["t06"]
            if dataset == "D02" and t03 is None:
                missing.append(case)
                outside_reasons[case] = "native T03 observation unavailable"
                continue
            http = load(run / "tools" / (t03["identity"] + ".json")) if t03 else {}
            label, diagnostics[case], fact_counts[case] = reconcile(ref, http)
            if dataset == "D02":
                label["qualification"] = None
            else:
                label.update(
                    technology=[],
                    technology_absent=[],
                    technology_unobservable=[],
                    technology_adjudicated=False,
                )
            label = Label.model_validate_json(json.dumps(label))
            label_ref = dict(
                name=f"{case}-label",
                **write(
                    target / f"{case}-label",
                    json_ready(label),
                ),
            )
            if dataset == "D02":
                input_path = run / "tools" / (t03["identity"] + ".json")
                input_ref = add_artifact(
                    target / f"{case}-input",
                    input_path,
                    {key: t03[key] for key in ("sha256", "bytes")},
                )
                if t06 and load(run / "tools" / (t06["identity"] + ".json")).get("data"):
                    result_ref = add_artifact(
                        target / f"{case}-t06",
                        run / "tools" / (t06["identity"] + ".json"),
                        {key: t06[key] for key in ("sha256", "bytes")},
                    )
                    sources[case] = dict(kind="capture", result=result_ref)
                    native_bytes += result_ref["bytes"]
            else:
                input_ref = add_artifact(
                    target / f"{case}-input",
                    run.parents[1] / "input.json",
                    intake["input"],
                )
                copied = target / run.name
                mkdir(copied)
                for name, metadata in intake["files"].items():
                    path = copied / name
                    for parent in reversed(path.parents):
                        if parent.is_relative_to(copied) and not parent.exists():
                            mkdir(parent)
                    add_artifact(path, run / name, metadata)
                if inventory(copied) != intake["files"]:
                    raise ValueError("native run copy differs")
                native_bytes += intake["run_disk_bytes"]
                sources[case] = dict(
                    kind="discovery",
                    run_id=intake["run_id"],
                    audit_id=intake["audit_id"],
                    manifest_sha256=intake["files"]["run.json"]["sha256"],
                )
            rows.append(
                dict(
                    case_id=case,
                    stratum=ref["strata"][dataset],
                    source_family=ref["family"],
                    rights_ref=f"rights-{case}",
                    captured_at=intake["captured_at"],
                    input=input_ref,
                    label=label_ref,
                    audit_id=intake["audit_id"] if dataset == "D03" else None,
                )
            )
        size = native_bytes + sum(row["input"]["bytes"] + row["label"]["bytes"] for row in rows)
        result = dict(
            admitted=len(rows),
            outside_scorer=missing,
            exclusions=exclusions,
            outside_scorer_reasons=outside_reasons,
            selected=len(cases) + len(exclusions),
            projected_read_bytes=size,
            comparability=diagnostics,
            factual_coverage=fact_counts,
            status="no admitted cases",
        )
        if size > MAX_DATASET:
            result["status"] = "verified read budget exceeded"
        elif rows:
            manifest = Manifest.model_validate_json(
                json.dumps(
                    dict(
                        dataset=f"M08-{dataset}",
                        version="guided-pilot",
                        frozen_at=now().isoformat(),
                        reviewer="kamil",
                        policy_pins=policy_pins(),
                        cases=rows,
                        regression_input_hashes=[regression_sha256],
                        regression_families=["historical-construction-v01"],
                    )
                )
            )
            manifest_pin = write(target / "manifest.json", manifest.model_dump_json().encode())
            index = Sources.model_validate_json(
                json.dumps(
                    dict(
                        manifest_sha256=manifest_pin["sha256"],
                        cases=sources,
                    )
                )
            )
            index_pin = write(target / "verified-sources.json", index.model_dump_json().encode())
            result.update(status="bound", manifest=manifest_pin, sources=index_pin)
        results[dataset] = result
    return results


def score_bound(root, binding, *, reports=None):
    for dataset, status in binding.items():
        if status["status"] == "bound":
            report = assess_verified(
                root / "scoring" / dataset,
                status["manifest"]["sha256"],
                status["sources"]["sha256"],
            )
            path = (
                reports / f"{dataset}.json"
                if reports
                else root / "scoring" / dataset / "report.json"
            )
            write(path, report)
