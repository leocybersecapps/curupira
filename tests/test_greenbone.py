from pathlib import Path

import pytest

from curupira.adapters.greenbone import parse

FIXTURE = Path(__file__).parent / "fixtures" / "greenbone_sample.xml"


@pytest.fixture(scope="module")
def findings():
    return parse(FIXTURE)


def test_parses_all_results(findings):
    assert len(findings) == 3


def test_extracts_log4shell(findings):
    log4j = next(f for f in findings if "Log4j" in f.title)
    assert log4j.cves == ("CVE-2021-44228",)
    assert log4j.cvss_base == 10.0
    assert log4j.host == "10.0.0.5"
    assert log4j.port == "443/tcp"
    assert log4j.severity_label == "High"
    assert log4j.source == "greenbone"


def test_finding_with_no_cves(findings):
    ssh = next(f for f in findings if "SSH" in f.title)
    assert ssh.cves == ()
    assert ssh.cvss_base == 5.3
    assert ssh.host == "10.0.0.10"


def test_falls_back_to_hostname_when_no_ip_text(tmp_path):
    xml = """<?xml version="1.0"?>
<report>
  <results>
    <result id="r1">
      <name>X</name>
      <host><hostname>only-hostname</hostname></host>
      <nvt oid="1"><name>X</name><cvss_base>5.0</cvss_base><refs/></nvt>
      <severity>5.0</severity>
    </result>
  </results>
</report>
"""
    p = tmp_path / "report.xml"
    p.write_text(xml, encoding="utf-8")
    parsed = parse(p)
    assert parsed[0].host == "only-hostname"


def test_ignores_malformed_cve_refs(tmp_path):
    xml = """<?xml version="1.0"?>
<report>
  <results>
    <result id="r1">
      <name>X</name>
      <host>1.2.3.4</host>
      <nvt oid="1">
        <name>X</name>
        <cvss_base>5.0</cvss_base>
        <refs>
          <ref type="cve" id="not-a-cve"/>
          <ref type="cve" id="CVE-2024-99999"/>
        </refs>
      </nvt>
      <severity>5.0</severity>
    </result>
  </results>
</report>
"""
    p = tmp_path / "report.xml"
    p.write_text(xml, encoding="utf-8")
    parsed = parse(p)
    assert parsed[0].cves == ("CVE-2024-99999",)
