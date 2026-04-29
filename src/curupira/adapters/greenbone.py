import re
from pathlib import Path
from xml.etree.ElementTree import Element

from defusedxml.ElementTree import parse as _parse_xml

from curupira.models import Finding

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


def parse(path: Path) -> list[Finding]:
    tree = _parse_xml(path)
    root = tree.getroot()
    findings: list[Finding] = []
    for result in root.iter("result"):
        finding = _parse_result(result)
        if finding is not None:
            findings.append(finding)
    return findings


def _parse_result(result: Element) -> Finding | None:
    nvt = result.find("nvt")
    title = (
        (nvt.findtext("name") if nvt is not None else None)
        or result.findtext("name")
        or ""
    ).strip()
    if not title:
        return None

    cves = _extract_cves(nvt) if nvt is not None else ()

    cvss = _safe_float(nvt.findtext("cvss_base") if nvt is not None else None)
    if cvss is None:
        cvss = _safe_float(result.findtext("severity"))

    return Finding(
        source="greenbone",
        source_id=result.attrib.get("id", ""),
        title=title,
        description=(result.findtext("description") or "").strip(),
        cves=cves,
        cvss_base=cvss,
        severity_label=_text(result.findtext("threat")),
        host=_extract_host(result),
        port=_text(result.findtext("port")),
        raw_metadata={
            "nvt_oid": (nvt.attrib.get("oid", "") if nvt is not None else ""),
            "family": (nvt.findtext("family") if nvt is not None else "") or "",
        },
    )


def _extract_cves(nvt: Element) -> tuple[str, ...]:
    cves: list[str] = []
    for ref in nvt.findall("refs/ref"):
        if ref.attrib.get("type", "").lower() != "cve":
            continue
        cve_id = ref.attrib.get("id", "").strip().upper()
        if _CVE_RE.match(cve_id):
            cves.append(cve_id)
    return tuple(dict.fromkeys(cves))


def _extract_host(result: Element) -> str | None:
    host_el = result.find("host")
    if host_el is None:
        return None
    if host_el.text and host_el.text.strip():
        return host_el.text.strip()
    hostname = host_el.findtext("hostname")
    return hostname.strip() if hostname else None


def _safe_float(s: str | None) -> float | None:
    if s is None or not s.strip():
        return None
    try:
        return float(s)
    except ValueError:
        return None


def _text(s: str | None) -> str | None:
    if s is None:
        return None
    stripped = s.strip()
    return stripped or None
