# Curupira

> Contextual vulnerability prioritization. Cut through scanner noise to find what actually matters.

In Brazilian folklore, the **Curupira** is a forest guardian whose feet face backwards — the prints he leaves in the dirt mislead invaders, sending them away from what he protects.

This tool takes the *opposite* approach to a vulnerability scanner: instead of producing more footprints, it cuts through them. You feed Curupira the output of the scanners you already run. It cross-references public threat intelligence — CISA KEV, FIRST EPSS, and (soon) OSV / GHSA / ExploitDB — and returns a prioritized list with traceable rationale: which findings actually matter this week, and why.

## Why

Modern scanners are excellent at finding vulnerabilities. They are terrible at telling you which ones matter. A typical enterprise scan returns thousands of findings; nobody can act on thousands. CVSS alone has been broken for a decade. EPSS helps but is one signal among many.

Curupira is built around one idea: **deterministic, explainable prioritization first; AI as an optional layer for narrative**. The core works offline, with no LLM, no API keys, no telemetry. The output is rules-based scoring that you can audit, reproduce, and trust.

## Status

Early alpha. Roadmap below.

| Capability | Status |
|---|---|
| Greenbone GVM XML report ingestion | ✅ |
| Trivy JSON report ingestion (containers, SBOMs, filesystems) | ✅ |
| CISA KEV correlation (with local cache) | ✅ |
| FIRST EPSS correlation | ✅ |
| Deterministic scoring with explainable rationale | ✅ |
| Grype / Nuclei / Nessus / Qualys adapters | 🚧 planned |
| Optional LLM layer (BYOM) — Ollama provider | ✅ |
| Additional LLM providers (Gemini, OpenAI, Groq, OpenRouter) | 🚧 planned |
| OSV / GHSA / ExploitDB enrichment | 🚧 planned |
| Reachability analysis | 🔮 future |
| Patch-fix validation | 🔮 future |

## Install

```bash
pip install curupira
```

Or from source:

```bash
git clone https://github.com/leocybersecapps/curupira.git
cd curupira
pip install -e ".[dev]"
```

## Quick start

```bash
# Prioritize a Greenbone GVM XML export
curupira prioritize --input report.xml --source greenbone

# Prioritize a Trivy JSON report (containers, SBOMs, filesystems)
curupira prioritize --input trivy.json --source trivy

# Pipe JSON to other tools
curupira prioritize --input report.xml --source greenbone --format json > prioritized.json

# Show all findings, not just the top 25
curupira prioritize --input report.xml --top 0

# Fully offline — skip the KEV/EPSS lookups
curupira prioritize --input report.xml --no-enrich
```

### LLM-generated narratives (BYOM, opt-in)

The deterministic core does the prioritization. The LLM layer is optional and only adds a short natural-language explanation per finding — it never changes scoring.

```bash
# Default: local Ollama at http://localhost:11434 with llama3.1:8b
curupira prioritize --input report.xml --explain

# Pick a different local model
curupira prioritize --input report.xml --explain --llm-model qwen2.5:14b

# Point at a remote Ollama
curupira prioritize --input report.xml --explain --llm-url http://gpu-host:11434

# Limit cost/time: only narrate the top 5 findings (default 10)
curupira prioritize --input report.xml --explain --explain-top 5
```

Provider config can also come from environment variables: `CURUPIRA_LLM_PROVIDER`, `CURUPIRA_LLM_MODEL`, `CURUPIRA_OLLAMA_URL`. CLI flags take precedence.

If Ollama is unreachable Curupira logs a warning and continues without narratives — the prioritized output is unaffected.

The first run downloads and caches CISA KEV (~1 MB) and queries FIRST EPSS for the CVEs in your report. Cache lives in `~/.curupira/cache/` and is reused for 24 hours.

## How it scores

The deterministic engine uses an additive model. Each signal contributes a transparent component to the final score; the rationale on every finding tells you which signals fired and by how much.

| Signal | Contribution |
|---|---|
| Listed in CISA KEV (actively exploited) | +50 |
| KEV entry flags known ransomware-campaign use | +10 |
| FIRST EPSS probability *p* | +30 × *p* |
| CVSS base score *s* | +1.5 × *s* |

Buckets: `critical` (≥60), `high` (≥40), `medium` (≥20), `low` (≥5), `info` (<5).

This is intentionally simple. Every weight lives in `correlation.py` and is open to debate — issues and PRs welcome.

## Design principles

1. **Deterministic core, optional AI.** Reproducibility matters in security: the same input must produce the same output. The (planned) LLM layer is for narrative explanation, never for changing the score.
2. **Public data only.** No proprietary feeds, no telemetry, no phone-home.
3. **BYOM (Bring Your Own Model).** When the LLM layer lands, you choose the backend — local Ollama, Gemini free tier, OpenAI, whatever. Curupira will never ship a hosted SaaS.
4. **Adapters, not lock-in.** Curupira does not replace your scanners. It enriches whatever you already run.

## Development

```bash
pip install -e ".[dev]"
pytest
ruff check .
mypy
```

## License

Apache-2.0.
