from curupira.models import PrioritizedFinding


def build_prompt(p: PrioritizedFinding) -> str:
    f = p.finding

    cve_lines: list[str] = []
    for ctx in p.cve_contexts:
        flags: list[str] = []
        if ctx.in_kev:
            flags.append("CISA KEV")
        if ctx.kev_ransomware_use:
            flags.append("known ransomware-campaign use")
        if ctx.epss_probability is not None:
            flags.append(f"EPSS {ctx.epss_probability:.3f}")
        suffix = f" [{'; '.join(flags)}]" if flags else ""
        cve_lines.append(f"  - {ctx.cve_id}{suffix}")
    cve_block = "\n".join(cve_lines) if cve_lines else "  - (none referenced)"

    rationale = "; ".join(p.rationale) if p.rationale else "n/a"
    asset = f.host or "unknown"
    if f.port:
        asset = f"{asset} :{f.port}"

    cvss_line = (
        f"{f.cvss_base:.1f}" if f.cvss_base is not None else "unknown"
    )

    return (
        "You are a senior security engineer triaging vulnerability findings. "
        "Be specific, concise, and avoid generic security advice.\n\n"
        "Finding:\n"
        f"- Title: {f.title}\n"
        f"- Asset: {asset}\n"
        f"- Scanner severity: {f.severity_label or 'unknown'}\n"
        f"- CVSS base: {cvss_line}\n"
        f"- Curupira priority: {p.priority.upper()} (score {p.score:.1f})\n"
        f"- Curupira rationale: {rationale}\n"
        "- CVEs:\n"
        f"{cve_block}\n\n"
        "Write 2-3 sentences:\n"
        f"1. Why this is {p.priority.upper()} priority for this asset, "
        "referencing the actual exploit context.\n"
        "2. One concrete action to take this week.\n"
    )
