from collections.abc import Mapping, Sequence

from curupira.models import CveContext, Finding, PrioritizedFinding

KEV_WEIGHT = 50.0
KEV_RANSOMWARE_WEIGHT = 10.0
EPSS_WEIGHT = 30.0
CVSS_WEIGHT = 1.5

BUCKETS: tuple[tuple[float, str], ...] = (
    (60.0, "critical"),
    (40.0, "high"),
    (20.0, "medium"),
    (5.0, "low"),
)


def prioritize(
    findings: Sequence[Finding],
    cve_contexts: Mapping[str, CveContext],
) -> list[PrioritizedFinding]:
    out: list[PrioritizedFinding] = []
    for finding in findings:
        contexts = tuple(
            cve_contexts[cve] for cve in finding.cves if cve in cve_contexts
        )
        score, rationale = _score(finding, contexts)
        out.append(
            PrioritizedFinding(
                finding=finding,
                cve_contexts=contexts,
                score=score,
                priority=_bucket(score),
                rationale=rationale,
            )
        )
    out.sort(key=lambda p: p.score, reverse=True)
    return out


def _score(
    finding: Finding,
    contexts: Sequence[CveContext],
) -> tuple[float, tuple[str, ...]]:
    score = 0.0
    reasons: list[str] = []

    kev_cves = [c.cve_id for c in contexts if c.in_kev]
    if kev_cves:
        score += KEV_WEIGHT
        reasons.append(f"In CISA KEV (actively exploited): {', '.join(kev_cves)}")

    if any(c.kev_ransomware_use for c in contexts):
        score += KEV_RANSOMWARE_WEIGHT
        reasons.append("Known ransomware-campaign use")

    epss_values = [c.epss_probability for c in contexts if c.epss_probability is not None]
    if epss_values:
        epss_max = max(epss_values)
        score += EPSS_WEIGHT * epss_max
        reasons.append(f"EPSS probability {epss_max:.3f}")

    if finding.cvss_base is not None:
        score += CVSS_WEIGHT * finding.cvss_base
        reasons.append(f"CVSS base {finding.cvss_base:.1f}")

    if not contexts and not finding.cves:
        reasons.append("No CVE references - limited public context")

    return score, tuple(reasons)


def _bucket(score: float) -> str:
    for threshold, label in BUCKETS:
        if score >= threshold:
            return label
    return "info"
