import os
import runpy
from pathlib import Path

# Guard the test runner and subprocesses, including T01's PSL worker.
offline = Path(__file__).parent / "offline"
runpy.run_path(str(offline / "sitecustomize.py"))
existing_path = os.environ.get("PYTHONPATH")
os.environ["PYTHONPATH"] = os.pathsep.join(
    (str(offline), existing_path) if existing_path else (str(offline),)
)
