"""Pydantic schemas shared by every layer."""

from __future__ import annotations

import re
from datetime import date, datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field, field_validator, model_validator

from techdebt_ai.config import INSUFFICIENT_DATA


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


# --------------------------------------------------------------------------- input

_SPLIT = re.compile(r"^\s*(?P<name>.+?)(?:\s*(?:==|@|\s)\s*v?(?P<version>\d[\w.\-+]*))?\s*$")


class TechInput(BaseModel):
    """One technology to review, e.g. `django 4.2`."""

    name: str
    version: str | None = None

    @property
    def key(self) -> str:
        """Stable identifier used as the memory key (version-independent)."""
        return re.sub(r"[^a-z0-9]+", "-", self.name.lower()).strip("-")

    @property
    def label(self) -> str:
        return f"{self.name} {self.version}" if self.version else self.name

    @classmethod
    def parse(cls, line: str) -> "TechInput | None":
        """Parse `django 4.2`, `react@17`, `python==3.8`, `spring boot 2.7`."""
        line = line.split("#", 1)[0].strip()
        if not line:
            return None
        m = _SPLIT.match(line)
        if not m:
            return cls(name=line)
        return cls(name=m.group("name").strip(), version=m.group("version"))

    @classmethod
    def parse_many(cls, text: str) -> list["TechInput"]:
        out: list[TechInput] = []
        seen: set[str] = set()
        for raw in (part for line in text.splitlines() for part in re.split(r"[,;]", line.split("#", 1)[0])):
            t = cls.parse(raw)
            if t and t.key not in seen:
                seen.add(t.key)
                out.append(t)
        return out


# ------------------------------------------------------------------- raw findings

class PageKind(str, Enum):
    RELEASES = "releases"
    GITHUB = "github"
    EOL = "eol"
    SECURITY = "security"
    OTHER = "other"


class CVEFact(BaseModel):
    id: str
    severity: str | None = None  # critical/high/medium/low
    cvss: float | None = None
    affects_version_in_use: bool | None = None
    summary: str | None = None
    source_url: str


class ExtractedFacts(BaseModel):
    """Structured facts Firecrawl's JSON format pulled out of ONE page."""

    latest_version: str | None = None
    latest_release_date: str | None = None  # ISO date
    eol_date_for_version_in_use: str | None = None  # ISO date
    version_in_use_is_eol: bool | None = None
    cves: list[dict[str, Any]] = Field(default_factory=list)


class SourcePage(BaseModel):
    url: str
    title: str | None = None
    kind: PageKind = PageKind.OTHER
    markdown: str = ""
    extracted: ExtractedFacts | None = None
    fetched_at: datetime = Field(default_factory=utcnow)


class Fact(BaseModel):
    """A single value plus the scraped URL that backs it."""

    value: str
    source_url: str


class RawFindings(BaseModel):
    tech: TechInput
    pages: list[SourcePage] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)

    # merged, evidence-backed facts (filled by the collector)
    latest_version: Fact | None = None
    latest_release_date: Fact | None = None
    eol_date: Fact | None = None
    is_eol: Fact | None = None
    cves: list[CVEFact] = Field(default_factory=list)

    @property
    def source_urls(self) -> set[str]:
        return {p.url for p in self.pages}

    @property
    def has_evidence(self) -> bool:
        return bool(self.pages)


# ------------------------------------------------------------------- assessment

class Flag(str, Enum):
    GREEN = "GREEN"
    AMBER = "AMBER"
    RED = "RED"
    UNKNOWN = "UNKNOWN"  # rendered as "insufficient data"

    @property
    def severity(self) -> int:
        return {"UNKNOWN": 0, "GREEN": 1, "AMBER": 2, "RED": 3}[self.value]


class Action(str, Enum):
    UPGRADE = "upgrade"
    REPLACE = "replace"
    MONITOR = "monitor"
    NONE = "none"
    INVESTIGATE = "investigate"  # used when data is insufficient


class Signal(BaseModel):
    """Deterministic check result. `triggered=None` means we lacked evidence."""

    name: str
    triggered: bool | None
    detail: str
    source_url: str | None = None


class Claim(BaseModel):
    """A reported value. Either backed by a source URL or 'insufficient data'."""

    value: str = INSUFFICIENT_DATA
    source_url: str | None = None

    @model_validator(mode="after")
    def _needs_source(self) -> "Claim":
        if self.value.strip().lower() != INSUFFICIENT_DATA and not self.source_url:
            raise ValueError(f"claim '{self.value}' has no source_url; use '{INSUFFICIENT_DATA}'")
        return self

    @property
    def known(self) -> bool:
        return self.value.strip().lower() != INSUFFICIENT_DATA


class Vulnerability(BaseModel):
    id: str
    severity: str = "unknown"
    summary: str = ""
    source_url: str


class Assessment(BaseModel):
    """The output contract. The LLM must return JSON valid against this schema."""

    tech_key: str
    name: str
    version_in_use: str | None = None
    assessed_at: datetime = Field(default_factory=utcnow)

    latest_version: Claim = Field(default_factory=Claim)
    version_gap: str = INSUFFICIENT_DATA
    last_release_date: Claim = Field(default_factory=Claim)
    maintenance_activity: Claim = Field(default_factory=Claim)
    eol_date: Claim = Field(default_factory=Claim)
    vulnerabilities: list[Vulnerability] = Field(default_factory=list)

    flag: Flag = Flag.UNKNOWN
    flag_reason: str = INSUFFICIENT_DATA
    flag_evidence_urls: list[str] = Field(default_factory=list)
    suggested_action: Action = Action.INVESTIGATE
    priority: int = Field(default=3, ge=1, le=5, description="1 = most urgent")

    signals: list[Signal] = Field(default_factory=list)
    change_since_last: str | None = None
    sources: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)
    analyzer: str = "llm"

    @field_validator("flag", mode="before")
    @classmethod
    def _upper_flag(cls, v: Any) -> Any:
        return v.upper() if isinstance(v, str) else v

    @field_validator("suggested_action", mode="before")
    @classmethod
    def _lower_action(cls, v: Any) -> Any:
        return v.lower() if isinstance(v, str) else v


class AssessmentDiff(BaseModel):
    tech_key: str
    name: str
    previous_flag: Flag | None
    new_flag: Flag
    previous_assessed_at: datetime | None = None
    flag_changed: bool = False
    new_risks: list[str] = Field(default_factory=list)
    resolved_risks: list[str] = Field(default_factory=list)
    summary: str = ""

    @property
    def is_first_review(self) -> bool:
        return self.previous_flag is None


class Failure(BaseModel):
    tech: str
    stage: str
    error: str


class ReviewReport(BaseModel):
    generated_at: datetime = Field(default_factory=utcnow)
    assessments: list[Assessment] = Field(default_factory=list)
    diffs: list[AssessmentDiff] = Field(default_factory=list)
    failures: list[Failure] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)

    @property
    def needs_attention(self) -> list[Assessment]:
        """RED/AMBER/UNKNOWN items, most severe and most urgent first."""
        items = [a for a in self.assessments if a.flag != Flag.GREEN]
        order = {Flag.RED: 0, Flag.AMBER: 1, Flag.UNKNOWN: 2, Flag.GREEN: 3}
        return sorted(items, key=lambda a: (order[a.flag], a.priority, a.name.lower()))

    @property
    def changed(self) -> list[AssessmentDiff]:
        return [d for d in self.diffs if d.flag_changed or d.new_risks or d.resolved_risks]


def parse_iso_date(value: str | None) -> date | None:
    if not value:
        return None
    m = re.search(r"(\d{4})-(\d{2})-(\d{2})", value)
    if m:
        try:
            return date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
        except ValueError:
            return None
    m = re.fullmatch(r"\s*(\d{4})-(\d{2})\s*", value)
    if m:
        return date(int(m.group(1)), int(m.group(2)), 1)
    return None
