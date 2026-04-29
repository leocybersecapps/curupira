import json
import re
from pathlib import Path
from typing import Any

from curupira.models import Finding

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_CVSS_PROVIDER_PRIORITY: tuple[str, ...] = ("nvd", "redhat", "ghsa")
_CVSS_SCORE_KEYS: tuple[str, ...] = ("V40Score", "V31Score", "V3Score", "V2Score")


def parse(path: Path) -> list[Finding]:
    with path.open(encoding="utf-8") as f:
        data = json.load(f)
    artifact = _text(data.get("ArtifactName"))
    findings: list[Finding] = []
    for result in data.get("Results") or []:
        if not isinstance(result, dict):
            continue
        target = _text(result.get("Target")) or ""
        result_class = _text(result.get("Class")) or ""
        for vuln in result.get("Vulnerabilities") or []:
            if not isinstance(vuln, dict):
                continue
            finding = _parse_vuln(
                vuln,
                artifact=artifact,
                target=target,
                result_class=result_class,
            )
            if finding is not None:
                findings.append(finding)
    return findings


def _parse_vuln(
    vuln: dict[str, Any],
    *,
    artifact: str | None,
    target: str,
    result_class: str,
) -> Finding | None:
    vid = (_text(vuln.get("VulnerabilityID")) or "").upper()
    if not vid:
        return None

    cves: tuple[str, ...] = (vid,) if _CVE_RE.match(vid) else ()

    pkg = _text(vuln.get("PkgName")) or ""
    installed = _text(vuln.get("InstalledVersion")) or ""
    fixed = _text(vuln.get("FixedVersion")) or ""

    title = _text(vuln.get("Title")) or (f"{pkg} {vid}".strip() if pkg else vid)

    return Finding(
        source="trivy",
        source_id=f"{target}|{pkg}|{vid}" if pkg else f"{target}|{vid}",
        title=title,
        description=_text(vuln.get("Description")) or "",
        cves=cves,
        cvss_base=_extract_cvss(vuln.get("CVSS") or {}),
        severity_label=_text(vuln.get("Severity")),
        host=artifact,
        port=None,
        raw_metadata={
            "vulnerability_id": vid,
            "pkg_name": pkg,
            "installed_version": installed,
            "fixed_version": fixed,
            "target": target,
            "class": result_class,
        },
    )


def _extract_cvss(cvss: Any) -> float | None:
    if not isinstance(cvss, dict):
        return None
    for provider in _CVSS_PROVIDER_PRIORITY:
        score = _score_from_provider(cvss.get(provider))
        if score is not None:
            return score
    for scores in cvss.values():
        score = _score_from_provider(scores)
        if score is not None:
            return score
    return None


def _score_from_provider(scores: Any) -> float | None:
    if not isinstance(scores, dict):
        return None
    for key in _CVSS_SCORE_KEYS:
        value = scores.get(key)
        if isinstance(value, int | float):
            return float(value)
    return None


def _text(value: Any) -> str | None:
    if value is None:
        return None
    stripped = str(value).strip()
    return stripped or None
