"""Compare a new assessment with the latest stored one."""

from __future__ import annotations

from techdebt_ai.schemas import Assessment, AssessmentDiff, Flag


def _risks(a: Assessment) -> dict[str, str]:
    """Risk id -> human description. Triggered signals plus known vulnerabilities."""
    out = {f"signal:{s.name}": s.detail for s in a.signals if s.triggered}
    out.update({f"vuln:{v.id}": f"{v.id} ({v.severity})" for v in a.vulnerabilities})
    return out


def compute_diff(previous: Assessment | None, new: Assessment) -> AssessmentDiff:
    if previous is None:
        return AssessmentDiff(
            tech_key=new.tech_key, name=new.name, previous_flag=None, new_flag=new.flag,
            summary=f"first review: {new.flag.value}",
        )
    changed = previous.flag != new.flag
    since = previous.assessed_at.date().isoformat()

    # No evidence this time means nothing was re-checked, so the old risks are not "resolved".
    if new.flag is Flag.UNKNOWN and changed:
        return AssessmentDiff(
            tech_key=new.tech_key, name=new.name, previous_flag=previous.flag, new_flag=new.flag,
            previous_assessed_at=previous.assessed_at, flag_changed=True,
            summary=f"could not be re-checked (insufficient data); last known: {previous.flag.value} on {since}",
        )

    old_r, new_r = _risks(previous), _risks(new)
    added = [new_r[k] for k in new_r if k not in old_r]
    resolved = [old_r[k] for k in old_r if k not in new_r]

    if changed:
        summary = f"was {previous.flag.value}, now {new.flag.value}"
        if added:
            summary += " because " + "; ".join(added[:3])
        elif resolved:
            summary += " because resolved: " + "; ".join(resolved[:3])
    elif added:
        summary = f"still {new.flag.value}; new risks: " + "; ".join(added[:3])
    elif resolved:
        summary = f"still {new.flag.value}; resolved: " + "; ".join(resolved[:3])
    else:
        summary = f"no change since {since} ({new.flag.value})"
    if previous.version_in_use != new.version_in_use and new.version_in_use:
        summary += f" (version in use {previous.version_in_use or '?'} -> {new.version_in_use})"

    return AssessmentDiff(
        tech_key=new.tech_key, name=new.name, previous_flag=previous.flag, new_flag=new.flag,
        previous_assessed_at=previous.assessed_at, flag_changed=changed,
        new_risks=added, resolved_risks=resolved, summary=summary,
    )
