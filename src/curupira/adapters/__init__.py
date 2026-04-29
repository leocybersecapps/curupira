from collections.abc import Callable
from pathlib import Path

from curupira.adapters.greenbone import parse as parse_greenbone
from curupira.adapters.trivy import parse as parse_trivy
from curupira.models import Finding

Adapter = Callable[[Path], list[Finding]]

ADAPTERS: dict[str, Adapter] = {
    "greenbone": parse_greenbone,
    "trivy": parse_trivy,
}
