"""Installed-wheel discovery and replay with the offline socket guard active."""

import json
from pathlib import Path
from stat import S_IMODE
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import UUID

from discovery_cases import CASES, run_case

from website_modernization.cli import main
from website_modernization.discovery.replay import replay
from website_modernization.network.registry import load_manifest

with TemporaryDirectory() as temporary:
    root = Path(temporary)
    seed = root / "input.json"
    seed.write_text(
        json.dumps(
            {
                "groups": [
                    {
                        "group_id": "first",
                        "name": "First",
                        "websites": ["example.pl", "www.example.pl"],
                    },
                    {
                        "group_id": "second",
                        "name": "Second",
                        "websites": ["HTTPS://Example.PL/path", {}],
                    },
                ]
            }
        )
    )
    output = root / "out"
    assert main(["discover", "--input", str(seed), "--output-dir", str(output)]) == 3
    (path,) = output.glob("*/batch.json")
    batch = json.loads(path.read_bytes())
    assert S_IMODE(path.stat().st_mode) == 0o600
    assert (batch["accepted"], batch["rejected"], batch["unique_valid"]) == (3, 1, 2)
    assert batch["dispositions"] == {"audited_new": 2, "reused_audit": 1}
    assert batch["registry_request_count"] == 0
    assert all(
        replay(path.parent, UUID(audit["identity"])).status == "INSUFFICIENT_DATA"
        for audit in batch["audits"]
    )
    assert load_manifest().access == "unverified"
    with patch("website_modernization.network.registry.exchange", side_effect=AssertionError):
        synthetic = run_case(root / "network-fixture", CASES[0])
    assert synthetic["actual"] == "CANDIDATE" and synthetic["with_evidence"] > 0
    with patch(
        "website_modernization.discovery.workflow.candidate_report",
        side_effect=ValueError("Synthetic candidate preparation failure."),
    ):
        result = run_case(root / "candidate-recovery", CASES[0])
    assert result["actual"] == "CANDIDATE"
    recovered = next((root / "candidate-recovery").rglob("batch.json"))
    document = json.loads(recovered.read_bytes())
    assert document["candidate_publication_failed"] == 1
    assert document["state"] == "partial" and document["candidates"] == []
    audit_id = document["audits"][0]["identity"]
    assert main(["replay", "--run-dir", str(recovered.parent), "--audit-id", audit_id]) == 0
    historic = root / "historical"
    historic.mkdir(mode=0o700)
    historic_manifest = historic / "run.json"
    historic_manifest.write_text('{"schema_version":"1.1"}')
    historic_manifest.chmod(0o600)
    assert main(["replay", "--run-dir", str(historic), "--audit-id", audit_id]) == 1
