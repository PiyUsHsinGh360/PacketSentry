"""
HTML report rendering (Stage 15).

Renders an existing `AnalysisResult` (Stage 13) as a static,
self-contained HTML investigation report. This is the "Jinja2 -> HTML"
half of the roadmap documented in `docs/ARCHITECTURE.md`
("Reporting: Jinja2 -> HTML, then PDF on top of the same template") -
PDF generation on top of this same template is an explicit future
extension point, not implemented in this stage (see
`docs/DECISION_LOG.md` ADR-026).

This module never re-derives, re-scores, or reinterprets anything -
it only formats fields that already exist on `AnalysisResult`/
`Finding`. It performs no detection, correlation, or risk-scoring
logic, no file I/O beyond reading its own bundled template, and no
network access of any kind.

Security note: several fields reachable from `AnalysisResult`
(`Finding.affected_hosts`, `Finding.explanation`,
`Finding.correlation_reasons`, the uploaded `filename`, etc.)
ultimately derive from attacker-controlled packet content or a
client-supplied filename - never trusted input. Jinja2's autoescaping
is enabled specifically so this data can never inject HTML/script
content into a report that a human will open in a browser.
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from app.analysis.analysis_model import AnalysisResult

_TEMPLATES_DIR = Path(__file__).parent / "templates"

_env = Environment(
    loader=FileSystemLoader(str(_TEMPLATES_DIR)),
    autoescape=select_autoescape(enabled_extensions=("j2", "html"), default=True),
)


def render_html_report(
    result: AnalysisResult,
    filename: str,
    generated_at: datetime | None = None,
) -> str:
    """Render `result` as a static HTML investigation report.

    `filename` is the original client-supplied capture name (never a
    server filesystem path - callers must not pass one).

    `generated_at` defaults to the current UTC time if omitted. Pass
    an explicit value (as tests do) to get byte-identical output for
    a given `(result, filename, generated_at)` triple - the renderer
    itself never reads the clock unless the caller omits this
    argument, and performs no other nondeterministic operation
    (no random IDs, no filesystem/network access, no unordered
    iteration - every list on `AnalysisResult`/`Finding` is already
    produced in deterministic, sorted order by the layers below it).
    """
    if generated_at is None:
        generated_at = datetime.now(timezone.utc)

    template = _env.get_template("report.html.j2")
    return template.render(
        result=result,
        filename=filename,
        generated_at=generated_at,
    )
