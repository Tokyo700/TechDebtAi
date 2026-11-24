"""Deterministic signals and flag rules. The LLM explains these; it does not invent them."""

from __future__ import annotations

from datetime import date

from techdebt_ai.config import INSUFFICIENT_DATA, Settings
from techdebt_ai.schemas import (
    Action,
    Assessment,
    Claim,
    Flag,
    PageKind,
    RawFindings,
    Signal,
    Vulnerability,
    parse_iso_date,
)
from techdebt_ai.collectors.firecrawl_collector import parse_version

EOL_PASSED = "eol_passed"
STALE_RELEASE = "no_release_12_months"
MAJOR_BEHIND = "major_version_behind"
CRITICAL_CVE = "critical_cve"

RED_SIGNALS = {EOL_PASSED, CRITICAL_CVE}
AMBER_SIGNALS = {STALE_RELEASE, MAJOR_BEHIND}


def _is_critical(sev: str | None, cvss: float | None) -> bool:
    return (sev or "").lower() == "critical" or (cvss is not None and cvss >= 9.0)


def evaluate(findings: RawFindings, today: date, settings: Settings) -> list[Signal]:
    tech = findings.tech
    signals: list[Signal] = []

    # 1. EOL passed
    eol = parse_iso_date(findings.eol_date.value) if findings.eol_date else None
    if eol:
        passed = eol <= today
        signals.append(Signal(
            name=EOL_PASSED, triggered=passed, source_url=findings.eol_date.source_url,
            detail=f"EOL for {tech.label} {'was' if passed else 'is'} {eol.isoformat()}"
                   + (f" ({(today - eol).days} days ago)" if passed else f" (in {(eol - today).days} days)"),
        ))
    elif findings.is_eol:
        passed = findings.is_eol.value == "true"
        signals.append(Signal(name=EOL_PASSED, triggered=passed, source_url=findings.is_eol.source_url,
                              detail=f"{tech.label} is {'' if passed else 'not '}listed as end-of-life"))
    else:
        signals.append(Signal(name=EOL_PASSED, triggered=None, detail=f"EOL date: {INSUFFICIENT_DATA}"))

    # 2. No release in over N days
    rel = parse_iso_date(findings.latest_release_date.value) if findings.latest_release_date else None
    if rel:
        age = (today - rel).days
        signals.append(Signal(
            name=STALE_RELEASE, triggered=age > settings.stale_release_days,
            source_url=findings.latest_release_date.source_url,
            detail=f"last release {rel.isoformat()} ({age} days ago)",
        ))
    else:
        signals.append(Signal(name=STALE_RELEASE, triggered=None, detail=f"last release date: {INSUFFICIENT_DATA}"))

    # 3. Major version(s) behind
    used, latest = parse_version(tech.version), parse_version(findings.latest_version.value if findings.latest_version else None)
    if used and latest:
        gap = latest.major - used.major
        signals.append(Signal(
            name=MAJOR_BEHIND, triggered=gap >= settings.major_versions_behind,
            source_url=findings.latest_version.source_url,
            detail=f"in use {tech.version}, latest {findings.latest_version.value} ({max(gap, 0)} major version(s) behind)",
        ))
    else:
        why = "version in use not given" if not used else f"latest version: {INSUFFICIENT_DATA}"
        signals.append(Signal(name=MAJOR_BEHIND, triggered=None, detail=why))

    # 4. Critical CVE mentioned (and not explicitly ruled out for the version in use)
    crit = [c for c in findings.cves if _is_critical(c.severity, c.cvss) and c.affects_version_in_use is not False]
    looked = any(p.kind == PageKind.SECURITY for p in findings.pages) or bool(findings.cves)
    if crit:
        signals.append(Signal(name=CRITICAL_CVE, triggered=True, source_url=crit[0].source_url,
                              detail="critical vulnerability mentioned: " + ", ".join(c.id for c in crit[:5])))
    elif looked:
        src = next((p.url for p in findings.pages if p.kind == PageKind.SECURITY), findings.cves[0].source_url if findings.cves else None)
        signals.append(Signal(name=CRITICAL_CVE, triggered=False, source_url=src,
                              detail=f"no critical CVE found ({len(findings.cves)} advisories seen)"))
    else:
        signals.append(Signal(name=CRITICAL_CVE, triggered=None, detail=f"security advisories: {INSUFFICIENT_DATA}"))
    return signals


def rule_flag(signals: list[Signal], has_evidence: bool) -> Flag:
    if not has_evidence or all(s.triggered is None for s in signals):
        return Flag.UNKNOWN
    fired = {s.name for s in signals if s.triggered}
    if fired & RED_SIGNALS:
        return Flag.RED
    if fired & AMBER_SIGNALS:
        return Flag.AMBER
    return Flag.GREEN


def reconcile_flag(rule: Flag, proposed: Flag, evidence_urls: list[str], scraped: set[str]) -> tuple[Flag, str | None]:
    """The rule flag is the floor. The LLM may only escalate, and only with scraped evidence."""
    if proposed == rule:
        return rule, None
    if rule == Flag.UNKNOWN:
        return rule, f"LLM proposed {proposed.value} but deterministic signals had insufficient data; kept UNKNOWN"
    if proposed.severity < rule.severity:
        return rule, f"LLM proposed {proposed.value}; kept rule-based {rule.value} (LLM may not downgrade)"
    cited = [u for u in evidence_urls if u in scraped]
    if cited:
        return proposed, f"escalated from rule-based {rule.value} to {proposed.value} on cited evidence"
    return rule, f"LLM proposed {proposed.value} without scraped evidence; kept rule-based {rule.value}"


def version_gap(in_use: str | None, latest: str | None) -> str:
    u, l = parse_version(in_use), parse_version(latest)
    if not u or not l:
        return INSUFFICIENT_DATA
    if l <= u:
        return "up to date"
    if l.major > u.major:
        return f"{l.major - u.major} major version(s) behind ({in_use} -> {latest})"
    if l.minor > u.minor:
        return f"{l.minor - u.minor} minor version(s) behind ({in_use} -> {latest})"
    return f"patch release(s) behind ({in_use} -> {latest})"


def default_action(flag: Flag, signals: list[Signal]) -> Action:
    fired = {s.name for s in signals if s.triggered}
    if flag == Flag.UNKNOWN:
        return Action.INVESTIGATE
    if flag == Flag.RED:
        # EOL + no releases at all looks abandoned rather than just old
        return Action.REPLACE if {EOL_PASSED, STALE_RELEASE} <= fired and MAJOR_BEHIND not in fired else Action.UPGRADE
    if flag == Flag.AMBER:
        return Action.UPGRADE if MAJOR_BEHIND in fired else Action.MONITOR
    return Action.NONE


def default_priority(flag: Flag, signals: list[Signal]) -> int:
    fired = {s.name for s in signals if s.triggered}
    if flag == Flag.RED:
        return 1 if CRITICAL_CVE in fired else 2
    return {Flag.AMBER: 3, Flag.UNKNOWN: 4, Flag.GREEN: 5}[flag]


def deterministic_assessment(findings: RawFindings, signals: list[Signal], today: date) -> Assessment:
    """A complete, evidence-only assessment. Used as the LLM's ground truth and as fallback."""
    tech = findings.tech
    flag = rule_flag(signals, findings.has_evidence)
    fired = [s for s in signals if s.triggered]

    def claim(f) -> Claim:
        return Claim(value=f.value, source_url=f.source_url) if f else Claim()

    maintenance = Claim()
    rel = parse_iso_date(findings.latest_release_date.value) if findings.latest_release_date else None
    if rel:
        age = (today - rel).days
        level = "active" if age <= 180 else "slowing" if age <= 365 else "inactive"
        maintenance = Claim(value=f"{level} (last release {age} days ago)", source_url=findings.latest_release_date.source_url)

    if flag == Flag.UNKNOWN:
        reason = f"{INSUFFICIENT_DATA}: no usable evidence was scraped"
    elif fired:
        reason = "; ".join(s.detail for s in fired)
    else:
        reason = "no risk signals triggered: " + "; ".join(s.detail for s in signals if s.triggered is False)

    return Assessment(
        tech_key=tech.key,
        name=tech.name,
        version_in_use=tech.version,
        latest_version=claim(findings.latest_version),
        version_gap=version_gap(tech.version, findings.latest_version.value if findings.latest_version else None),
        last_release_date=claim(findings.latest_release_date),
        maintenance_activity=maintenance,
        eol_date=claim(findings.eol_date),
        vulnerabilities=[
            Vulnerability(id=c.id, severity=c.severity or "unknown", summary=c.summary or "", source_url=c.source_url)
            for c in findings.cves
        ],
        flag=flag,
        flag_reason=reason,
        flag_evidence_urls=sorted({s.source_url for s in fired if s.source_url}),
        suggested_action=default_action(flag, signals),
        priority=default_priority(flag, signals),
        signals=signals,
        sources=sorted(findings.source_urls),
        analyzer="rules",
    )
