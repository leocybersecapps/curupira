from curupira.llm.prompts import build_prompt
from curupira.models import CveContext, Finding, PrioritizedFinding


def _ctx(cve, *, in_kev=False, ransomware=False, epss=None):
    return CveContext(
        cve_id=cve,
        in_kev=in_kev,
        kev_due_date="2026-01-01" if in_kev else None,
        kev_ransomware_use=ransomware,
        epss_probability=epss,
        epss_percentile=epss,
    )


def _pf(
    *,
    title="X",
    host=None,
    port=None,
    cvss=None,
    severity=None,
    cves=(),
    contexts=(),
    score=10.0,
    priority="low",
    rationale=(),
):
    return PrioritizedFinding(
        finding=Finding(
            source="t",
            source_id="1",
            title=title,
            description="",
            cves=cves,
            cvss_base=cvss,
            severity_label=severity,
            host=host,
            port=port,
        ),
        cve_contexts=contexts,
        score=score,
        priority=priority,
        rationale=rationale,
    )


def test_includes_finding_title_and_priority():
    p = _pf(title="Log4Shell", priority="critical", score=103.3)
    out = build_prompt(p)
    assert "Log4Shell" in out
    assert "CRITICAL" in out
    assert "103.3" in out


def test_renders_cve_kev_and_epss_flags():
    contexts = (_ctx("CVE-2021-44228", in_kev=True, ransomware=True, epss=0.944),)
    p = _pf(cves=("CVE-2021-44228",), contexts=contexts, priority="critical")
    out = build_prompt(p)
    assert "CVE-2021-44228" in out
    assert "CISA KEV" in out
    assert "ransomware-campaign use" in out
    assert "EPSS 0.944" in out


def test_handles_no_cves():
    p = _pf(cves=(), contexts=())
    out = build_prompt(p)
    assert "(none referenced)" in out


def test_includes_host_and_port_when_present():
    p = _pf(host="10.0.0.5", port="443/tcp")
    out = build_prompt(p)
    assert "10.0.0.5" in out
    assert ":443/tcp" in out


def test_falls_back_to_unknown_host():
    p = _pf(host=None)
    out = build_prompt(p)
    assert "Asset: unknown" in out


def test_renders_cvss_when_known():
    p = _pf(cvss=7.5)
    out = build_prompt(p)
    assert "CVSS base: 7.5" in out


def test_renders_unknown_cvss():
    p = _pf(cvss=None)
    out = build_prompt(p)
    assert "CVSS base: unknown" in out


def test_omits_flags_block_when_no_signals():
    contexts = (_ctx("CVE-2024-1234", in_kev=False, epss=None),)
    p = _pf(cves=("CVE-2024-1234",), contexts=contexts)
    out = build_prompt(p)
    assert "CVE-2024-1234" in out
    assert "[CISA KEV" not in out
