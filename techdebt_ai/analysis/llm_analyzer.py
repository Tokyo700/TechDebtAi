"""LLM analysis: prompt construction, provider clients, JSON parsing + grounding checks."""

from __future__ import annotations

import json
import logging
import re
from datetime import date
from typing import Protocol

from pydantic import ValidationError

from techdebt_ai.analysis import rules
from techdebt_ai.config import INSUFFICIENT_DATA, Settings
from techdebt_ai.schemas import Action, Assessment, Claim, Flag, RawFindings, Signal

log = logging.getLogger(__name__)

PAGE_EXCERPT_CHARS = 2500


# ------------------------------------------------------------------ providers

class LLMClient(Protocol):
    name: str

    def complete(self, system: str, user: str) -> str: ...


class AnthropicLLM:
    def __init__(self, api_key: str, model: str, max_tokens: int) -> None:
        import anthropic

        self._client = anthropic.Anthropic(api_key=api_key)
        self.model, self.max_tokens, self.name = model, max_tokens, f"anthropic:{model}"

    def complete(self, system: str, user: str) -> str:
        resp = self._client.messages.create(
            model=self.model,
            max_tokens=self.max_tokens,
            system=system,
            messages=[{"role": "user", "content": user}],
        )
        return "".join(getattr(b, "text", "") for b in resp.content)


class OpenAILLM:
    def __init__(self, api_key: str, model: str, max_tokens: int) -> None:
        import openai

        self._client = openai.OpenAI(api_key=api_key)
        self.model, self.max_tokens, self.name = model, max_tokens, f"openai:{model}"

    def complete(self, system: str, user: str) -> str:
        resp = self._client.chat.completions.create(
            model=self.model,
            max_completion_tokens=self.max_tokens,
            response_format={"type": "json_object"},
            messages=[{"role": "system", "content": system}, {"role": "user", "content": user}],
        )
        return resp.choices[0].message.content or ""


def make_llm_client(settings: Settings) -> tuple[LLMClient | None, str | None]:
    """Return (client, warning). `None` client means rules-only analysis."""
    p = settings.llm_provider
    if p == "none":
        return None, None
    if p == "anthropic":
        if not settings.anthropic_api_key:
            return None, "ANTHROPIC_API_KEY not set; using rules-only analysis"
        return AnthropicLLM(settings.anthropic_api_key, settings.anthropic_model, settings.llm_max_tokens), None
    if p == "openai":
        if not settings.openai_api_key:
            return None, "OPENAI_API_KEY not set; using rules-only analysis"
        return OpenAILLM(settings.openai_api_key, settings.openai_model, settings.llm_max_tokens), None
    return None, f"unknown LLM_PROVIDER '{p}'; using rules-only analysis"


# ------------------------------------------------------------------ prompting

SYSTEM_PROMPT = f"""You are a technology-debt analyst helping an engineering manager.
You receive (a) deterministic SIGNALS computed by code, (b) a BASELINE assessment built only from those
signals, (c) EVIDENCE pages scraped from the web, each with a URL, and (d) the PREVIOUS assessment, if any.

Rules:
- Treat SIGNALS as established facts. The baseline flag is the minimum flag. You may raise it only if a
  scraped page shows a concrete risk; then list those URLs in flag_evidence_urls. Never lower it.
- Every value you report must come from the evidence. Every Claim needs a source_url copied exactly from an
  EVIDENCE URL. If you cannot support a value, set value to "{INSUFFICIENT_DATA}" and source_url to null.
- Vulnerabilities must each have a source_url from the EVIDENCE list. Do not list CVEs from memory.
- flag_reason: 1-3 sentences, specific and evidence-based (dates, versions, CVE ids). If the previous
  review had a different flag, say what changed (e.g. "was AMBER, now RED because EOL passed").
- suggested_action: one of upgrade | replace | monitor | none | investigate. priority: 1 (urgent) to 5.
- Output ONLY one JSON object, no prose, no markdown fences."""

OUTPUT_TEMPLATE = {
    "latest_version": {"value": "string or insufficient data", "source_url": "EVIDENCE URL or null"},
    "version_gap": "string",
    "last_release_date": {"value": "YYYY-MM-DD or insufficient data", "source_url": "..."},
    "maintenance_activity": {"value": "active/slowing/inactive + why, or insufficient data", "source_url": "..."},
    "eol_date": {"value": "YYYY-MM-DD or insufficient data", "source_url": "..."},
    "vulnerabilities": [{"id": "CVE-...", "severity": "critical|high|medium|low|unknown", "summary": "...", "source_url": "..."}],
    "flag": "GREEN|AMBER|RED|UNKNOWN",
    "flag_reason": "string",
    "flag_evidence_urls": ["EVIDENCE URL"],
    "suggested_action": "upgrade|replace|monitor|none|investigate",
    "priority": 3,
}


def _signal_line(s: Signal) -> str:
    state = {True: "TRIGGERED", False: "ok", None: "UNKNOWN"}[s.triggered]
    return f"- {s.name}: {state} — {s.detail}" + (f" [source: {s.source_url}]" if s.source_url else "")


def build_prompt(findings: RawFindings, signals: list[Signal], baseline: Assessment,
                 previous: Assessment | None, today: date) -> str:
    tech = findings.tech
    parts = [f"TODAY: {today.isoformat()}", f"TECHNOLOGY: {tech.name}", f"VERSION IN USE: {tech.version or 'not specified'}", "",
             "SIGNALS:", *(_signal_line(s) for s in signals), "",
             "BASELINE (rule-based):",
             json.dumps(baseline.model_dump(mode="json", include={
                 "latest_version", "version_gap", "last_release_date", "maintenance_activity", "eol_date",
                 "vulnerabilities", "flag", "flag_reason", "suggested_action", "priority"}), indent=1), ""]
    if previous:
        parts += ["PREVIOUS ASSESSMENT:", json.dumps({
            "assessed_at": previous.assessed_at.date().isoformat(),
            "version_in_use": previous.version_in_use, "flag": previous.flag.value,
            "flag_reason": previous.flag_reason, "latest_version": previous.latest_version.value,
            "eol_date": previous.eol_date.value, "vulnerabilities": [v.id for v in previous.vulnerabilities],
        }, indent=1), ""]
    else:
        parts += ["PREVIOUS ASSESSMENT: none (first review)", ""]
    parts.append("EVIDENCE:")
    if not findings.pages:
        parts.append("(no pages could be scraped)")
    for i, p in enumerate(findings.pages, 1):
        parts.append(f"[{i}] URL: {p.url}\n    kind: {p.kind.value}  title: {p.title or ''}")
        if p.extracted:
            parts.append("    extracted: " + p.extracted.model_dump_json(exclude_none=True))
        parts.append("    excerpt:\n" + p.markdown[:PAGE_EXCERPT_CHARS])
    parts += ["", "Return JSON with exactly these keys:", json.dumps(OUTPUT_TEMPLATE, indent=1)]
    return "\n".join(parts)


def extract_json(text: str) -> dict:
    text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text.strip(), flags=re.M)
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end <= start:
        raise ValueError("no JSON object found in model output")
    data = json.loads(text[start: end + 1])
    if not isinstance(data, dict):
        raise ValueError("model output is not a JSON object")
    return data


# ------------------------------------------------------------------ analyzer

LLM_KEYS = set(OUTPUT_TEMPLATE)


class LLMAnalyzer:
    def __init__(self, llm: LLMClient | None, settings: Settings) -> None:
        self.llm = llm
        self.settings = settings

    def analyze(self, findings: RawFindings, signals: list[Signal], previous: Assessment | None, today: date) -> Assessment:
        baseline = rules.deterministic_assessment(findings, signals, today)
        if self.llm is None:
            return baseline

        fixed = {
            "tech_key": baseline.tech_key, "name": baseline.name, "version_in_use": baseline.version_in_use,
            "assessed_at": baseline.assessed_at, "signals": signals, "sources": baseline.sources,
            "analyzer": self.llm.name,
        }
        prompt = build_prompt(findings, signals, baseline, previous, today)
        last_error = ""
        for attempt in (1, 2):  # first try + one retry on invalid output
            user = prompt if attempt == 1 else (
                f"{prompt}\n\nYOUR PREVIOUS OUTPUT WAS INVALID: {last_error}\nReturn corrected JSON only.")
            try:
                raw = self.llm.complete(SYSTEM_PROMPT, user)
            except Exception as e:  # noqa: BLE001 - provider/network failure: no point retrying blindly
                baseline.notes.append(f"LLM call failed ({type(e).__name__}); rule-based assessment used")
                log.warning("LLM call failed for %s: %s", findings.tech.label, e)
                return baseline
            try:
                data = {k: v for k, v in extract_json(raw).items() if k in LLM_KEYS}
                candidate = Assessment.model_validate({**data, **fixed})
            except (ValueError, ValidationError) as e:
                last_error = str(e)[:800]
                log.info("invalid LLM output for %s (attempt %d): %s", findings.tech.label, attempt, last_error)
                continue
            return ground(candidate, baseline, findings)

        baseline.notes.append("LLM returned invalid JSON twice; rule-based assessment used")
        return baseline


def ground(a: Assessment, baseline: Assessment, findings: RawFindings) -> Assessment:
    """Enforce: every claim cites a scraped URL; rule flag is the floor."""
    scraped = findings.source_urls
    notes: list[str] = []

    for field in ("latest_version", "last_release_date", "maintenance_activity", "eol_date"):
        claim: Claim = getattr(a, field)
        base_claim: Claim = getattr(baseline, field)
        if claim.known and claim.source_url not in scraped:
            notes.append(f"dropped {field} '{claim.value}' (source not among scraped pages)")
            claim = Claim()
        if not claim.known and base_claim.known:
            claim = base_claim  # deterministic fact the LLM failed to carry over
        setattr(a, field, claim)

    kept = [v for v in a.vulnerabilities if v.source_url in scraped]
    if len(kept) < len(a.vulnerabilities):
        notes.append(f"dropped {len(a.vulnerabilities) - len(kept)} vulnerability claim(s) without scraped source")
    have = {v.id for v in kept}
    a.vulnerabilities = kept + [v for v in baseline.vulnerabilities if v.id not in have]

    flag, note = rules.reconcile_flag(baseline.flag, a.flag, a.flag_evidence_urls, scraped)
    if note:
        notes.append(note)
    if flag != a.flag:
        a.flag = flag
        a.flag_reason = baseline.flag_reason
        a.suggested_action = baseline.suggested_action
        a.priority = baseline.priority
        a.flag_evidence_urls = baseline.flag_evidence_urls
    else:
        a.flag_evidence_urls = sorted({u for u in a.flag_evidence_urls if u in scraped} | set(baseline.flag_evidence_urls))
    if a.flag == Flag.UNKNOWN:
        a.suggested_action = Action.INVESTIGATE
    if not a.version_gap.strip():
        a.version_gap = baseline.version_gap or INSUFFICIENT_DATA
    a.notes.extend(notes)
    return a
