import json as _json
from dataclasses import asdict
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from curupira import __version__
from curupira.adapters import ADAPTERS
from curupira.correlation import prioritize as _prioritize
from curupira.enrichers.epss import EpssEnricher
from curupira.enrichers.kev import KevEnricher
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

    if output_format == "json":
        _emit_json(prioritized)
    elif output_format == "table":
        _emit_table(prioritized, top=top)
    else:
        console.print(f"[red]Unknown format '{output_format}'.[/] Use 'table' or 'json'.")
        raise typer.Exit(2)


def _emit_table(items: list[PrioritizedFinding], top: int) -> None:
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


def _emit_json(items: list[PrioritizedFinding]) -> None:
    payload = [asdict(item) for item in items]
    print(_json.dumps(payload, indent=2, default=str))


def main() -> None:
    app()


if __name__ == "__main__":
    main()
