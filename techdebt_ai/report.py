"""Markdown report writer. Every claim is printed with its source URL or 'insufficient data'."""

from __future__ import annotations

from techdebt_ai.config import INSUFFICIENT_DATA
from techdebt_ai.schemas import Assessment, Claim, Flag, ReviewReport

FLAG_ICON = {Flag.RED: "🔴", Flag.AMBER: "🟠", Flag.GREEN: "🟢", Flag.UNKNOWN: "⚪"}


def flag_label(flag: Flag) -> str:
    return f"{FLAG_ICON[flag]} {flag.value if flag != Flag.UNKNOWN else 'INSUFFICIENT DATA'}"


def _esc(s: str) -> str:
    return s.replace("|", "\\|").replace("\n", " ")


def claim_md(c: Claim) -> str:
    if not c.known:
        return f"_{INSUFFICIENT_DATA}_"
    return f"{_esc(c.value)} ([source]({c.source_url}))"


def assessment_md(a: Assessment) -> str:
    lines = [
        f"### {flag_label(a.flag)} — {a.name} {a.version_in_use or ''}".rstrip(),
        "",
        f"**Why:** {a.flag_reason}",
    ]
    if a.flag_evidence_urls:
        lines.append("**Evidence:** " + ", ".join(f"[{i}]({u})" for i, u in enumerate(a.flag_evidence_urls, 1)))
    lines += [
        f"**Suggested action:** `{a.suggested_action.value}` (priority {a.priority})",
        f"**Since last review:** {a.change_since_last or 'n/a'}",
        "",
        "| Item | Value |",
        "|---|---|",
        f"| Latest version | {claim_md(a.latest_version)} |",
        f"| Version gap | {_esc(a.version_gap)} |",
        f"| Last release | {claim_md(a.last_release_date)} |",
        f"| Maintenance | {claim_md(a.maintenance_activity)} |",
        f"| End of life | {claim_md(a.eol_date)} |",
    ]
    if a.vulnerabilities:
        vulns = "<br>".join(f"{_esc(v.id)} ({v.severity}) [source]({v.source_url})" for v in a.vulnerabilities[:10])
    else:
        vulns = "none found in scraped sources" if a.sources else f"_{INSUFFICIENT_DATA}_"
    lines.append(f"| Vulnerabilities | {vulns} |")
    lines += ["", "<details><summary>Deterministic signals</summary>", ""]
    for s in a.signals:
        state = {True: "⚠️ triggered", False: "✅ ok", None: "❔ unknown"}[s.triggered]
        src = f" ([source]({s.source_url}))" if s.source_url else ""
        lines.append(f"- **{s.name}** — {state}: {s.detail}{src}")
    if a.notes:
        lines += ["", "Notes:", *(f"- {n}" for n in a.notes)]
    lines += ["", f"Analyzer: `{a.analyzer}` · Sources scraped: {len(a.sources)}", "", "</details>", ""]
    return "\n".join(lines)


def render_markdown(report: ReviewReport) -> str:
    counts = {f: sum(1 for a in report.assessments if a.flag == f) for f in Flag}
    out = [
        "# Technology Debt Review",
        "",
        f"Generated {report.generated_at:%Y-%m-%d %H:%M} UTC · "
        + " · ".join(f"{flag_label(f)}: {counts[f]}" for f in (Flag.RED, Flag.AMBER, Flag.GREEN, Flag.UNKNOWN)),
        "",
        "## Needs attention",
        "",
    ]
    if report.needs_attention:
        out += ["| # | Technology | Flag | Action | Reason |", "|---|---|---|---|---|"]
        for i, a in enumerate(report.needs_attention, 1):
            out.append(f"| {i} | {a.name} {a.version_in_use or ''} | {flag_label(a.flag)} | "
                       f"{a.suggested_action.value} | {_esc(a.flag_reason)[:200]} |")
    else:
        out.append("Nothing needs attention. 🎉")

    out += ["", "## Changed since last review", ""]
    if report.changed:
        for d in report.changed:
            out.append(f"- **{d.name}**: {d.summary}")
    else:
        firsts = sum(1 for d in report.diffs if d.is_first_review)
        out.append("No changes." + (f" ({firsts} technolog{'y' if firsts == 1 else 'ies'} reviewed for the first time.)" if firsts else ""))

    out += ["", "## Details", ""]
    order = {Flag.RED: 0, Flag.AMBER: 1, Flag.UNKNOWN: 2, Flag.GREEN: 3}
    for a in sorted(report.assessments, key=lambda a: (order[a.flag], a.priority, a.name.lower())):
        out.append(assessment_md(a))

    if report.failures or report.warnings:
        out += ["## Run problems", ""]
        out += [f"- ❌ {f.tech} ({f.stage}): {f.error}" for f in report.failures]
        out += [f"- ⚠️ {w}" for w in report.warnings]
        out.append("")
    return "\n".join(out)
