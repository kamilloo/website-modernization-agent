import runpy
from pathlib import Path

# Cover both direct calls in the test runner and subprocesses launched with the guard.
runpy.run_path(str(Path(__file__).parent / "offline" / "sitecustomize.py"))
