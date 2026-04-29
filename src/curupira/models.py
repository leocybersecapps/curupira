from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Finding:
    source: str
    source_id: str
    title: str
    description: str
    cves: tuple[str, ...]
    cvss_base: float | None
    severity_label: str | None
    host: str | None = None
    port: str | None = None
    raw_metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class CveContext:
    cve_id: str
    in_kev: bool
    kev_due_date: str | None
    kev_ransomware_use: bool
    epss_probability: float | None
    epss_percentile: float | None


@dataclass(frozen=True)
class PrioritizedFinding:
    finding: Finding
    cve_contexts: tuple[CveContext, ...]
    score: float
    priority: str
    rationale: tuple[str, ...]
    narrative: str | None = None
