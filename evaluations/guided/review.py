"""Render independently measured facts and capture the operator's adjudication."""

from hashlib import sha256
from pathlib import Path

import dns.message
from pydantic import TypeAdapter

from website_modernization.discovery.contracts import OUTCOMES
from website_modernization.evaluation import Key, Label
from website_modernization.models.signatures import load_catalogue

from .storage import load, read, write


def worksheet(reference_dir):
    lines = ["REFERENCE REVIEW — private", "Use the independent evidence below. Unknown is valid."]
    roots = []
    statuses = []
    for path in sorted(reference_dir.glob("[0-9][0-9][0-9][0-9].json")):
        record = load(path)
        facts = record["facts"]
        artifact = record["artifact"]
        raw = read(reference_dir / artifact["name"]) if artifact else None
        if artifact and (
            sha256(raw).hexdigest() != artifact["sha256"] or len(raw) != artifact["bytes"]
        ):
            raise ValueError("reference journal artifact differs")
        kind = record["kind"]
        lines.append(f"{path.stem} {kind}  {ascii(facts)}")
        if kind == "dns" and raw is not None:
            answer = dns.message.from_wire(raw)
            for record_set in answer.answer:
                lines.append("    " + ascii(record_set.to_text())[:1500])
        if kind == "http-headers":
            statuses.append(facts)
        if kind == "html" and artifact:
            roots.append(dict(facts, sha256=artifact["sha256"], file=artifact["name"]))
            lines.append(f"    Static source: {artifact['name']} ({artifact['bytes']} bytes)")
    lines += [
        "",
        "Confirm technology from supporting evidence and independent corroboration.",
        "A missing marker is not a negative label. Leave uncertain findings unresolved.",
        "Confirm a qualification only when the independent root evidence supports rules 1.2.",
        "Record shared ownership, development family or template uncertainty before scoring.",
    ]
    text = "\n".join(lines) + "\n"
    write(reference_dir / "review.txt", text.encode())
    return text, roots, statuses


def adjudicate(reference_dir, ask=input, display=print):
    text, roots, statuses = worksheet(reference_dir)
    display(text)
    display(f"Worksheet and bounded static source: {reference_dir}")
    outcomes = set(OUTCOMES) - {"INVALID_TARGET"}
    display("Supported public-case qualification outcomes: " + ", ".join(sorted(outcomes)))
    catalog = load_catalogue()
    technology_ids = {entry[1] for entry in catalog.rules}
    display("Technology IDs: " + ", ".join(sorted(technology_ids)))
    qualification = ask("Qualification [blank = unresolved]: ").strip().upper() or None
    if qualification is not None and qualification not in outcomes:
        raise ValueError("unknown qualification outcome")

    def labels(prompt):
        result = sorted(set(ask(prompt).lower().replace(",", " ").split()))
        if not set(result) <= technology_ids:
            raise ValueError("unknown technology ID")
        return result

    positive = labels("Confirmed technology IDs [blank = unresolved]: ")
    negative = labels("Independently confirmed absent IDs [blank = none]: ")
    unknown = labels("Explicitly unobservable technology IDs [blank = none]: ")
    if sum(map(len, (positive, negative, unknown))) != len(set(positive + negative + unknown)):
        raise ValueError("conflicting technology labels")
    support = ask("Supporting HTML artifact ID from worksheet [blank = unresolved]: ").strip()
    selected = next((root for root in roots if Path(root["file"]).stem == support), None)
    if (positive or negative) and not selected:
        raise ValueError("technology adjudication requires a selected independent HTML capture")
    family = ask(
        "Family after development, template and prior-exposure review [blank = unresolved]: "
    ).strip()
    strata = {
        "D02": ask("D02 stratum [blank = unresolved]: ").strip(),
        "D03": ask("D03 stratum [blank = unresolved]: ").strip(),
    }
    for value in (family, *strata.values()):
        if value:
            TypeAdapter(Key).validate_python(value)
    rationale = ask("Evidence references and rationale [blank = unresolved]: ").strip()
    if (qualification or positive or negative) and not rationale:
        raise ValueError("adjudication requires provenance and rationale")
    label = Label.model_validate(
        dict(
            reference="guided-independent-reference",
            rationale=rationale or "Unresolved after review.",
            facts={},
            unobservable=frozenset(),
            eligible=frozenset(),
            technology=frozenset(positive),
            technology_absent=frozenset(negative),
            technology_unobservable=frozenset(unknown),
            technology_adjudicated=bool(positive or negative),
            qualification=qualification,
        )
    )
    if ask("Confirm these independent findings [CONFIRM]: ").strip() != "CONFIRM":
        raise ValueError("reference findings were not confirmed")
    return dict(
        label=json_ready(label),
        roots=roots,
        statuses=statuses,
        support=selected,
        family=family,
        strata=strata,
    )


def json_ready(label):
    output = label.model_dump(mode="json")
    for key in (
        "eligible",
        "unobservable",
        "technology",
        "technology_absent",
        "technology_unobservable",
    ):
        output[key] = sorted(output[key])
    return output
