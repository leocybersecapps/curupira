from curupira.correlation import prioritize
from curupira.models import CveContext, Finding


def _finding(cves=(), cvss=None, title="x"):
    return Finding(
        source="test",
        source_id="t1",
        title=title,
        description="",
        cves=cves,
        cvss_base=cvss,
        severity_label=None,
    )


def _ctx(cve, *, in_kev=False, ransomware=False, epss=None):
    return CveContext(
        cve_id=cve,
        in_kev=in_kev,
        kev_due_date="2026-01-01" if in_kev else None,
        kev_ransomware_use=ransomware,
        epss_probability=epss,
        epss_percentile=epss,
    )


def test_kev_dominates_over_high_cvss():
    f_kev = _finding(cves=("CVE-2021-1",), cvss=5.0, title="kev one")
    f_no_kev = _finding(cves=("CVE-2021-2",), cvss=9.5, title="no kev")
    contexts = {
        "CVE-2021-1": _ctx("CVE-2021-1", in_kev=True, epss=0.1),
        "CVE-2021-2": _ctx("CVE-2021-2", in_kev=False, epss=0.1),
    }
    out = prioritize([f_no_kev, f_kev], contexts)
    assert out[0].finding is f_kev
    assert any("CISA KEV" in r for r in out[0].rationale)


def test_critical_bucket():
    f = _finding(cves=("CVE-X",), cvss=10.0)
    contexts = {"CVE-X": _ctx("CVE-X", in_kev=True, ransomware=True, epss=0.95)}
    out = prioritize([f], contexts)
    assert out[0].priority == "critical"


def test_low_bucket_when_only_cvss():
    f = _finding(cves=(), cvss=7.5)
    out = prioritize([f], {})
    assert out[0].priority == "low"
    assert any("CVSS base" in r for r in out[0].rationale)


def test_info_bucket_when_no_signals():
    f = _finding(cves=(), cvss=None)
    out = prioritize([f], {})
    assert out[0].priority == "info"
    assert out[0].score == 0.0


def test_results_are_sorted_by_score_desc():
    contexts = {
        "CVE-A": _ctx("CVE-A", in_kev=True, epss=0.5),
        "CVE-B": _ctx("CVE-B", in_kev=False, epss=0.1),
    }
    findings = [
        _finding(cves=("CVE-B",), cvss=4.0, title="b"),
        _finding(cves=("CVE-A",), cvss=4.0, title="a"),
    ]
    out = prioritize(findings, contexts)
    assert [p.finding.title for p in out] == ["a", "b"]
