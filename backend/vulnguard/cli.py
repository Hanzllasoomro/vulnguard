"""VulnGuard command-line interface.

    python -m vulnguard <command> [options]

Commands:
    initdb                 create database tables
    seed                   load synthetic seed dataset
    collect                live-collect real CVE fixes (OSV -> GitHub)
    load-cvefixes  --db    bulk-load a CVEfixes SQLite dump
    bootstrap      [--live] [--cvefixes-db PATH]
    stats                  show dataset statistics
    train                  train + evaluate the detector
    detect  --file|--code  run the detector on code
    serve                  launch the FastAPI backend
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

import typer
from rich import print as rprint
from rich.table import Table

app = typer.Typer(add_completion=False, help="VulnGuard CLI")


@app.command()
def initdb():
    """Create all database tables."""
    from .db import init_db
    init_db()
    rprint("[green]Database initialized.[/green]")


@app.command()
def seed():
    """Load the synthetic seed dataset."""
    from .ingestion.bootstrap import load_seed
    from .db import init_db
    init_db()
    n = load_seed()
    rprint(f"[green]Inserted {n} seed samples.[/green]")


@app.command()
def collect(limit_per_pkg: int = 15, max_commits: int = 40):
    """Live-collect real CVE fixes from OSV -> GitHub."""
    from .ingestion.bootstrap import load_live
    from .db import init_db
    init_db()
    rprint("[cyan]Collecting live CVE fixes (rate-limited without a token)...[/cyan]")
    n = load_live(limit_per_pkg=limit_per_pkg, max_commits=max_commits)
    rprint(f"[green]Inserted {n} live samples.[/green]")


@app.command("load-cvefixes")
def load_cvefixes_cmd(db: str = typer.Option(..., help="Path to CVEfixes.db"),
                      limit: Optional[int] = None):
    """Bulk-load a CVEfixes SQLite dump."""
    from .ingestion.bootstrap import load_cvefixes
    from .db import init_db
    init_db()
    n = load_cvefixes(db, limit)
    rprint(f"[green]Inserted {n} CVEfixes samples.[/green]")


@app.command()
def bootstrap(live: bool = False, cvefixes_db: Optional[str] = None,
              live_max_commits: int = 40):
    """Populate the DB from seed (+ optional live / CVEfixes)."""
    from .ingestion.bootstrap import bootstrap as _bootstrap
    rep = _bootstrap(seed=True, live=live, cvefixes_db=cvefixes_db,
                     live_max_commits=live_max_commits)
    rprint(rep)


@app.command()
def crawl(limit_per_pkg: int = 30, max_commits: int = 600):
    """Large incremental real-data crawl across many packages (OSV -> GitHub)."""
    from .scripts.crawl import main as crawl_main
    import sys
    sys.argv = ["crawl", "--limit-per-pkg", str(limit_per_pkg),
                "--max-commits", str(max_commits)]
    crawl_main()


@app.command()
def stats():
    """Show dataset statistics."""
    from .ingestion.persist import dataset_stats
    st = dataset_stats()
    table = Table(title="VulnGuard dataset")
    table.add_column("metric"); table.add_column("value")
    table.add_row("total samples", str(st["total"]))
    table.add_row("vulnerable", str(st["by_label"]["vulnerable"]))
    table.add_row("safe", str(st["by_label"]["safe"]))
    table.add_row("by language", json.dumps(st["by_language"]))
    table.add_row("by source", json.dumps(st["by_source"]))
    rprint(table)


@app.command()
def train(test_size: float = 0.2):
    """Train + evaluate the detector."""
    from .ml.train import train as _train
    _train(test_size=test_size)


@app.command("train-gnn")
def train_gnn_cmd(epochs: int = 25):
    """Train the Graph Attention Network detector on AST graphs (needs torch)."""
    from .ml.train_gnn import train as _train_gnn
    _train_gnn(epochs=epochs)


@app.command()
def detect(file: Optional[Path] = None, code: Optional[str] = None,
           language: str = "auto"):
    """Run the detector on a file or a code string (language auto-detected)."""
    from .features.parser import detect_language, SUPPORTED_LANGUAGES
    from .features.langdetect import detect_language_from_content
    from .ml.registry import get_detector
    if file:
        code = file.read_text(encoding="utf-8", errors="ignore")
        if language in ("auto", "", None):
            language = detect_language(str(file)) or "auto"
    if not code:
        rprint("[red]Provide --file or --code[/red]")
        raise typer.Exit(1)
    if language not in SUPPORTED_LANGUAGES:
        guess = detect_language_from_content(code)
        rprint(f"[cyan]Auto-detected language: {guess.language} "
               f"({guess.confidence:.0%})[/cyan]")
        language = guess.language or "python"
    det = get_detector()
    res = det.predict(code, language)
    rprint(res.to_dict())


@app.command("scan-repo")
def scan_repo_cmd(path: Path = typer.Argument(..., help="Directory to scan"),
                  sarif: Optional[Path] = None, max_files: int = 2000):
    """Scan a local directory tree and report vulnerabilities."""
    from .scanning import scan_directory, to_sarif
    import json as _json
    res = scan_directory(str(path), max_files=max_files)
    st = res.summary()
    rprint(f"[cyan]Scanned {st['files_scanned']} files, {st['functions_scanned']} functions[/cyan]")
    rprint(f"[red]{st['vulnerable_findings']} vulnerable findings[/red] · by CWE: {st['by_cwe']}")
    for f in [x for x in res.findings if x.is_vulnerable][:40]:
        rprint(f"  {f.file}:{f.start_line} {f.func_name} [yellow]{f.cwe}[/yellow] ({f.score:.0%})")
    if sarif:
        Path(sarif).write_text(_json.dumps(to_sarif(res.to_dict()), indent=2))
        rprint(f"[green]SARIF written -> {sarif}[/green]")


@app.command("scan-github")
def scan_github_cmd(url: str, sarif: Optional[Path] = None, max_files: int = 150):
    """Scan a public GitHub repository (set VULNGUARD_GITHUB_TOKEN to avoid limits)."""
    from .scanning import scan_github_repo, to_sarif
    import json as _json
    rprint(f"[cyan]Scanning {url} ...[/cyan]")
    res = scan_github_repo(url, max_files=max_files)
    st = res.summary()
    rprint(f"[cyan]{st['target']} — {st['files_scanned']} files, {st['functions_scanned']} functions[/cyan]")
    rprint(f"[red]{st['vulnerable_findings']} vulnerable findings[/red] · by CWE: {st['by_cwe']}")
    for f in [x for x in res.findings if x.is_vulnerable][:40]:
        rprint(f"  {f.file}:{f.start_line} {f.func_name} [yellow]{f.cwe}[/yellow] ({f.score:.0%})")
    if sarif:
        Path(sarif).write_text(_json.dumps(to_sarif(res.to_dict()), indent=2))
        rprint(f"[green]SARIF written -> {sarif}[/green]")


@app.command()
def serve(host: str = "127.0.0.1", port: int = 8000, reload: bool = False):
    """Launch the FastAPI backend."""
    import uvicorn
    uvicorn.run("vulnguard.api.main:app", host=host, port=port, reload=reload)


if __name__ == "__main__":
    app()
