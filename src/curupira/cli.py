import json as _json
from dataclasses import asdict, replace
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from curupira import __version__
from curupira.adapters import ADAPTERS
from curupira.correlation import prioritize as _prioritize
from curupira.enrichers.epss import EpssEnricher
from curupira.enrichers.kev import KevEnricher
from curupira.llm import PROVIDERS as LLM_PROVIDERS
from curupira.llm import LLMError, make_provider
from curupira.models import CveContext, PrioritizedFinding

app = typer.Typer(
    name="curupira",
    no_args_is_help=True,
    add_completion=False,
    help="Contextual vulnerability prioritization. Cut through scanner noise.",
)
console = Console()


_PRIORITY_STYLE = {
    "critical": "bold red",
    "high": "red",
    "medium": "yellow",
    "low": "green",
    "info": "dim",
}


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"curupira {__version__}")
        raise typer.Exit()


@app.callback()
def _root(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            callback=_version_callback,
            is_eager=True,
            help="Show version and exit.",
        ),
    ] = False,
) -> None:
    pass


@app.command(help="Prioritize findings from a scanner report.")
def prioritize(
    input_path: Annotated[
        Path,
        typer.Option("--input", "-i", exists=True, readable=True, help="Scanner report file."),
    ],
    source: Annotated[
        str,
        typer.Option("--source", "-s", help=f"Scanner type. Supported: {', '.join(ADAPTERS)}"),
    ] = "greenbone",
    output_format: Annotated[
        str,
        typer.Option("--format", "-f", help="Output format: table | json"),
    ] = "table",
    cache_dir: Annotated[
        Path | None,
        typer.Option("--cache-dir", help="Directory for KEV/EPSS feed cache."),
    ] = None,
    no_enrich: Annotated[
        bool,
        typer.Option("--no-enrich", help="Skip KEV/EPSS enrichment (fully offline)."),
    ] = False,
    refresh: Annotated[
        bool,
        typer.Option("--refresh", help="Force re-download of cached feeds."),
    ] = False,
    top: Annotated[
        int,
        typer.Option("--top", help="Show top N findings in table format. 0 shows all."),
    ] = 25,
    explain: Annotated[
        bool,
        typer.Option(
            "--explain",
            help="Add an LLM-generated narrative per finding (BYOM, opt-in).",
        ),
    ] = False,
    llm_provider: Annotated[
        str,
        typer.Option(
            "--llm-provider",
            envvar="CURUPIRA_LLM_PROVIDER",
            help=f"LLM provider. Supported: {', '.join(LLM_PROVIDERS)}",
        ),
    ] = "ollama",
    llm_model: Annotated[
        str | None,
        typer.Option(
            "--llm-model",
            envvar="CURUPIRA_LLM_MODEL",
            help="Model name (e.g. 'llama3.1:8b'). Defaults are provider-specific.",
        ),
    ] = None,
    llm_url: Annotated[
        str | None,
        typer.Option(
            "--llm-url",
            envvar="CURUPIRA_OLLAMA_URL",
            help="Provider base URL (Ollama default: http://localhost:11434).",
        ),
    ] = None,
    explain_top: Annotated[
        int,
        typer.Option(
            "--explain-top",
            help="Limit narrative generation to the top N findings.",
        ),
    ] = 10,
) -> None:
    if source not in ADAPTERS:
        console.print(
            f"[red]Unknown source '{source}'.[/] Supported: {', '.join(ADAPTERS)}",
            highlight=False,
        )
        raise typer.Exit(2)

    findings = ADAPTERS[source](input_path)
    if output_format != "json":
        console.print(
            f"[dim]Parsed {len(findings)} findings from {source} report.[/dim]"
        )

    cve_contexts: dict[str, CveContext] = {}
    if not no_enrich:
        all_cves = sorted({cve for f in findings for cve in f.cves})
        if all_cves:
            resolved_cache_dir = cache_dir or (Path.home() / ".curupira" / "cache")
            kev = KevEnricher(
                cache_path=resolved_cache_dir / "kev.json",
                force_refresh=refresh,
            )
            epss = EpssEnricher()
            try:
                epss.fetch(all_cves)
            except Exception as exc:
                console.print(
                    f"[yellow]EPSS fetch failed: {exc}. "
                    f"Continuing without EPSS.[/yellow]"
                )
            for cve in all_cves:
                try:
                    in_kev, due, ransomware = kev.get(cve)
                except Exception as exc:
                    console.print(
                        f"[yellow]KEV lookup failed: {exc}. Continuing without KEV.[/yellow]"
                    )
                    in_kev, due, ransomware = (False, None, False)
                p, pct = epss.get(cve)
                cve_contexts[cve] = CveContext(
                    cve_id=cve,
                    in_kev=in_kev,
                    kev_due_date=due,
                    kev_ransomware_use=ransomware,
                    epss_probability=p,
                    epss_percentile=pct,
                )
            if output_format != "json":
                console.print(f"[dim]Enriched {len(all_cves)} unique CVEs.[/dim]")

    prioritized = _prioritize(findings, cve_contexts)

    if explain and prioritized:
        prioritized = _attach_narratives(
            prioritized,
            provider_name=llm_provider,
            model=llm_model,
            base_url=llm_url,
            top_n=explain_top,
            quiet=output_format == "json",
        )

    if output_format == "json":
        _emit_json(prioritized)
    elif output_format == "table":
        _emit_table(prioritized, top=top, show_narratives=explain)
    else:
        console.print(f"[red]Unknown format '{output_format}'.[/] Use 'table' or 'json'.")
        raise typer.Exit(2)


def _attach_narratives(
    items: list[PrioritizedFinding],
    *,
    provider_name: str,
    model: str | None,
    base_url: str | None,
    top_n: int,
    quiet: bool,
) -> list[PrioritizedFinding]:
    try:
        provider = make_provider(provider_name, model=model, base_url=base_url)
    except LLMError as exc:
        console.print(f"[yellow]LLM init failed: {exc}. Skipping narrative.[/yellow]")
        return items

    if not quiet:
        console.print(
            f"[dim]Generating narratives for top "
            f"{min(top_n, len(items))} findings via {provider_name}...[/dim]"
        )

    out: list[PrioritizedFinding] = []
    for index, item in enumerate(items):
        if index >= top_n:
            out.append(item)
            continue
        try:
            narrative = provider.explain(item)
        except LLMError as exc:
            if not quiet:
                console.print(
                    f"[yellow]LLM explain failed for finding #{index + 1}: "
                    f"{exc}.[/yellow]"
                )
            narrative = None
        out.append(replace(item, narrative=narrative or None))
    return out


def _emit_table(
    items: list[PrioritizedFinding],
    top: int,
    show_narratives: bool = False,
) -> None:
    table = Table(title="Curupira - Prioritized findings", show_lines=False)
    table.add_column("#", justify="right", style="dim")
    table.add_column("Priority", style="bold")
    table.add_column("Score", justify="right")
    table.add_column("Title", overflow="fold", max_width=50)
    table.add_column("Host")
    table.add_column("CVEs", overflow="fold", max_width=24)
    table.add_column("Rationale", overflow="fold")

    rows = items if top <= 0 else items[:top]
    for i, item in enumerate(rows, start=1):
        style = _PRIORITY_STYLE.get(item.priority, "")
        table.add_row(
            str(i),
            f"[{style}]{item.priority.upper()}[/]",
            f"{item.score:.1f}",
            item.finding.title,
            item.finding.host or "-",
            ", ".join(item.finding.cves) if item.finding.cves else "-",
            "; ".join(item.rationale) if item.rationale else "-",
        )
    console.print(table)
    remaining = len(items) - len(rows)
    if remaining > 0:
        console.print(
            f"[dim]... {remaining} more not shown. Use --top 0 for all, "
            f"or --format json for full output.[/dim]"
        )

    if show_narratives:
        narrated = [item for item in rows if item.narrative]
        if narrated:
            console.print()
            console.print("[bold]Narratives[/bold]")
            for i, item in enumerate(rows, start=1):
                if not item.narrative:
                    continue
                style = _PRIORITY_STYLE.get(item.priority, "")
                title = (
                    f"[{style}]#{i} - {item.priority.upper()}[/] - "
                    f"{item.finding.title}"
                )
                console.print(Panel(item.narrative, title=title, title_align="left"))


def _emit_json(items: list[PrioritizedFinding]) -> None:
    payload = [asdict(item) for item in items]
    print(_json.dumps(payload, indent=2, default=str))


def main() -> None:
    app()


if __name__ == "__main__":
    main()
