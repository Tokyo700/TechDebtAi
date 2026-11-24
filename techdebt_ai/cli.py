"""CLI: `techdebt review --file techs.txt`."""

from __future__ import annotations

import logging
from datetime import datetime
from pathlib import Path
from typing import Optional

import typer

from techdebt_ai.config import Settings
from techdebt_ai.memory import build_memory_store
from techdebt_ai.pipeline import ReviewPipeline
from techdebt_ai.report import flag_label, render_markdown
from techdebt_ai.schemas import TechInput

app = typer.Typer(add_completion=False, help="TechDebt AI: technology debt review assistant.")


@app.callback()
def main(verbose: bool = typer.Option(False, "--verbose", "-v", help="Debug logging.")) -> None:
    logging.basicConfig(level=logging.DEBUG if verbose else logging.WARNING, format="%(levelname)s %(name)s: %(message)s")
    # The HTTP libraries log request URLs at DEBUG; keep them quiet so nothing sensitive leaks.
    for noisy in ("httpx", "httpcore", "urllib3", "anthropic", "openai"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


@app.command()
def review(
    file: Optional[Path] = typer.Option(None, "--file", "-f", exists=True, readable=True, help="One technology per line, e.g. 'django 4.2'."),
    tech: list[str] = typer.Option([], "--tech", "-t", help="Technology to review (repeatable)."),
    out: Optional[Path] = typer.Option(None, "--out", "-o", help="Markdown report path (default: reports/review-<timestamp>.md)."),
    no_llm: bool = typer.Option(False, "--no-llm", help="Rules-only analysis (no LLM calls)."),
    env_file: Optional[Path] = typer.Option(None, "--env-file", help="Path to .env (default: ./.env)."),
) -> None:
    """Review technologies and write a Markdown report."""
    text = (file.read_text(encoding="utf-8") if file else "") + "\n" + "\n".join(tech)
    techs = TechInput.parse_many(text)
    if not techs:
        typer.echo("No technologies given. Use --file techs.txt or --tech 'django 4.2'.", err=True)
        raise typer.Exit(2)

    settings = Settings.from_env(env_file)
    pipeline = ReviewPipeline.from_settings(settings, use_llm=not no_llm)
    for w in pipeline.warnings:
        typer.secho(f"warning: {w}", fg=typer.colors.YELLOW, err=True)
    typer.echo(f"Memory: {pipeline.memory.name} · reviewing {len(techs)} technologies (≤{settings.max_pages_per_tech} pages each)")

    report = pipeline.run(techs, progress=lambda i, n, label: typer.echo(f"[{i}/{n}] {label} …"))

    typer.echo("")
    for a in report.assessments:
        typer.echo(f"{flag_label(a.flag):<22} {a.name} {a.version_in_use or ''}  → {a.suggested_action.value}  ({a.change_since_last})")
    for f in report.failures:
        typer.secho(f"FAILED {f.tech} [{f.stage}]: {f.error}", fg=typer.colors.RED, err=True)

    out = out or Path("reports") / f"review-{datetime.now():%Y%m%d-%H%M%S}.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render_markdown(report), encoding="utf-8")
    typer.echo(f"\nReport written to {out}")


@app.command()
def history(name: str, limit: int = typer.Option(10, "--limit", "-n")) -> None:
    """Show stored assessments for one technology."""
    store, w = build_memory_store(Settings.from_env())
    if w:
        typer.secho(f"warning: {w}", fg=typer.colors.YELLOW, err=True)
    key = TechInput(name=name).key
    items = store.get_history(key, limit=limit)
    if not items:
        typer.echo(f"No history for '{key}'.")
    for a in items:
        typer.echo(f"{a.assessed_at:%Y-%m-%d}  {flag_label(a.flag):<22} {a.version_in_use or '':<8} {a.flag_reason[:100]}")


@app.command()
def search(query: str, limit: int = typer.Option(10, "--limit", "-n")) -> None:
    """Free-text search over stored assessments."""
    store, _ = build_memory_store(Settings.from_env())
    for a in store.search(query, limit=limit):
        typer.echo(f"{a.assessed_at:%Y-%m-%d}  {a.name:<16} {flag_label(a.flag):<22} {a.flag_reason[:90]}")


if __name__ == "__main__":
    app()
