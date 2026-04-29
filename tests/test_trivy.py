import json
from pathlib import Path

import pytest

from curupira.adapters.trivy import parse

FIXTURE = Path(__file__).parent / "fixtures" / "trivy_sample.json"


@pytest.fixture(scope="module")
def findings():
    return parse(FIXTURE)


def test_parses_all_vulnerabilities(findings):
    assert len(findings) == 4


def test_extracts_log4shell(findings):
    log4j = next(f for f in findings if "Log4Shell" in f.title)
    assert log4j.cves == ("CVE-2021-44228",)
    assert log4j.cvss_base == 10.0
    assert log4j.host == "myapp:1.0"
    assert log4j.severity_label == "CRITICAL"
    assert log4j.source == "trivy"
    assert log4j.raw_metadata["pkg_name"] == "org.apache.logging.log4j:log4j-core"
    assert log4j.raw_metadata["installed_version"] == "2.14.0"
    assert log4j.raw_metadata["fixed_version"] == "2.15.0"


def test_ghsa_only_findings_have_no_cves(findings):
    ghsa = next(f for f in findings if "GHSA-only" in f.title)
    assert ghsa.cves == ()
    assert ghsa.raw_metadata["vulnerability_id"] == "GHSA-JFH8-C2JP-5V3Q"


def test_xz_backdoor_present(findings):
    xz = next(f for f in findings if "xz" in f.title.lower())
    assert xz.cves == ("CVE-2024-3094",)
    assert xz.cvss_base == 10.0


def test_handles_missing_cvss(tmp_path):
    payload = {
        "ArtifactName": "test",
        "Results": [
            {
                "Target": "t",
                "Class": "os-pkgs",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2024-1234",
                        "PkgName": "lib",
                        "Severity": "LOW",
                    }
                ],
            }
        ],
    }
    p = tmp_path / "report.json"
    p.write_text(json.dumps(payload), encoding="utf-8")
    parsed = parse(p)
    assert parsed[0].cvss_base is None
    assert parsed[0].cves == ("CVE-2024-1234",)


def test_prefers_nvd_over_redhat(tmp_path):
    payload = {
        "ArtifactName": "test",
        "Results": [
            {
                "Target": "t",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2024-5678",
                        "CVSS": {
                            "redhat": {"V3Score": 5.0},
                            "nvd": {"V3Score": 9.0},
                        },
                    }
                ],
            }
        ],
    }
    p = tmp_path / "report.json"
    p.write_text(json.dumps(payload), encoding="utf-8")
    parsed = parse(p)
    assert parsed[0].cvss_base == 9.0


def test_skips_non_cve_vuln_id_for_correlation(tmp_path):
    payload = {
        "Results": [
            {
                "Target": "t",
                "Vulnerabilities": [
                    {"VulnerabilityID": "CWE-79", "Title": "Just a CWE"},
                    {"VulnerabilityID": "", "Title": "Empty id - should be dropped"},
                ],
            }
        ],
    }
    p = tmp_path / "report.json"
    p.write_text(json.dumps(payload), encoding="utf-8")
    parsed = parse(p)
    assert len(parsed) == 1
    assert parsed[0].cves == ()
    assert parsed[0].raw_metadata["vulnerability_id"] == "CWE-79"
