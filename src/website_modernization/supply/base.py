from pathlib import Path
from typing import Protocol

from ..models.import_result import ImportResult


class WebsiteSource(Protocol):
    def fetch(self, path: Path) -> ImportResult: ...
