"""Orchestrates collect -> recall -> analyse -> diff -> save -> report.

A failure in any stage for one technology is recorded and the run continues.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import date
from typing import Callable, Protocol

from techdebt_ai.analysis import rules
from techdebt_ai.analysis.diff import compute_diff
from techdebt_ai.analysis.llm_analyzer import LLMAnalyzer, make_llm_client
from techdebt_ai.config import Settings
from techdebt_ai.memory import MemoryStore, MemoryUnavailableError, build_memory_store
from techdebt_ai.schemas import Assessment, Failure, RawFindings, ReviewReport, TechInput

log = logging.getLogger(__name__)

ProgressFn = Callable[[int, int, str], None]


class Collector(Protocol):
    def collect(self, tech: TechInput) -> RawFindings: ...


@dataclass
class ReviewPipeline:
    settings: Settings
    collector: Collector
    memory: MemoryStore
    analyzer: LLMAnalyzer
    today: Callable[[], date] = date.today
    warnings: list[str] = field(default_factory=list)

    @classmethod
    def from_settings(cls, settings: Settings, use_llm: bool = True) -> "ReviewPipeline":
        from techdebt_ai.collectors.firecrawl_collector import FirecrawlCollector

        warnings: list[str] = []
        memory, w = build_memory_store(settings)
        if w:
            warnings.append(w)
        llm, w = make_llm_client(settings) if use_llm else (None, "LLM disabled; rules-only analysis")
        if w:
            warnings.append(w)
        if not settings.firecrawl_api_key:
            warnings.append("FIRECRAWL_API_KEY not set; using Firecrawl keyless free tier (rate-limited)")
        return cls(settings, FirecrawlCollector(settings), memory, LLMAnalyzer(llm, settings), warnings=warnings)

    # ------------------------------------------------------------------
    def review_one(self, tech: TechInput, report: ReviewReport) -> Assessment | None:
        today = self.today()

        collect_failed = False
        try:
            findings = self.collector.collect(tech)
        except Exception as e:  # noqa: BLE001
            log.exception("collect failed for %s", tech.label)
            report.failures.append(Failure(tech=tech.label, stage="collect", error=f"{type(e).__name__}: {e}"))
            findings = RawFindings(tech=tech, errors=[str(e)])  # continue with "insufficient data"
            collect_failed = True
        for err in findings.errors:
            log.info("%s: %s", tech.label, err)

        previous: Assessment | None = None
        try:
            previous = self.memory.latest(tech.key)
        except MemoryUnavailableError as e:
            report.warnings.append(f"{tech.label}: history unavailable ({e}); compared against nothing")

        try:
            signals = rules.evaluate(findings, today, self.settings)
            assessment = self.analyzer.analyze(findings, signals, previous, today)
        except Exception as e:  # noqa: BLE001
            log.exception("analysis failed for %s", tech.label)
            report.failures.append(Failure(tech=tech.label, stage="analyse", error=f"{type(e).__name__}: {e}"))
            return None

        if findings.errors and not findings.pages:
            assessment.notes.append(f"collection problems: {len(findings.errors)} error(s), no pages scraped")

        diff = compute_diff(previous, assessment)
        assessment.change_since_last = diff.summary
        report.diffs.append(diff)
        report.assessments.append(assessment)

        if collect_failed or (findings.errors and not findings.pages):
            # an outage is not an observation; don't let it become next quarter's baseline
            report.warnings.append(f"{tech.label}: not saved to memory because collection failed")
            return assessment
        try:
            self.memory.save_assessment(assessment)
        except MemoryUnavailableError as e:
            report.warnings.append(f"{tech.label}: assessment not saved to memory ({e})")
        return assessment

    def run(self, techs: list[TechInput], progress: ProgressFn | None = None) -> ReviewReport:
        report = ReviewReport(warnings=list(self.warnings))
        for i, tech in enumerate(techs, 1):
            if progress:
                progress(i, len(techs), tech.label)
            try:
                self.review_one(tech, report)
            except Exception as e:  # noqa: BLE001 - last line of defence: never kill the run
                log.exception("unexpected failure for %s", tech.label)
                report.failures.append(Failure(tech=tech.label, stage="pipeline", error=f"{type(e).__name__}: {e}"))
        return report
