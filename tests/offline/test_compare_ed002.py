"""Preserve all 25 ED-002 adapter cases under their exact compatible reader."""

import os
import subprocess
import sys
from pathlib import Path


def test_pinned_ed002_adversarial_adapter_suite():
    repository = Path(__file__).resolve().parents[2]
    base = "0c456096414a9394751601600404429aaac85695"
    launcher = """
import runpy, sys
from pathlib import Path
root = Path(sys.argv[1])
sys.path[:0] = [str(root / "src"), str(root / "tests/offline")]
runpy.run_path(str(root / "tests/offline/sitecustomize.py"))
import pytest
raise SystemExit(pytest.main(["-q", str(root / "tests/offline/test_compare_ed002.py")]))
"""
    from tarfile import open as tar_open
    from tempfile import TemporaryDirectory, TemporaryFile

    git = ["git", "--no-replace-objects", "-C", str(repository)]
    common_dir = subprocess.check_output(
        [*git, "rev-parse", "--path-format=absolute", "--git-common-dir"], text=True
    ).strip()
    with TemporaryDirectory(prefix="bat003-ed002-tests-") as root, TemporaryFile() as output:
        subprocess.run(
            [*git, "archive", base, "src", "tests/offline", "evaluations/compare_ed002.py"],
            stdout=output,
            check=True,
            timeout=30,
        )
        output.seek(0)
        with tar_open(fileobj=output) as archive:
            archive.extractall(root, filter="data")
        report = subprocess.run(
            [sys.executable, "-I", "-B", "-c", launcher, root],
            env=dict(os.environ, GIT_DIR=common_dir, PYTHONPATH=f"{root}/tests/offline:{root}/src"),
            cwd=root,
            capture_output=True,
            text=True,
            timeout=120,
        )
    assert report.returncode == 0, report.stdout + report.stderr
    assert "25 passed" in report.stdout
