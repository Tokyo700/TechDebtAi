"""Streamlit UI. Run with:  streamlit run techdebt_ai/app.py"""

from __future__ import annotations

import sys
from datetime import datetime
from pathlib import Path

import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # allow `streamlit run techdebt_ai/app.py`

from techdebt_ai.config import Settings  # noqa: E402
from techdebt_ai.pipeline import ReviewPipeline  # noqa: E402
from techdebt_ai.report import claim_md, flag_label, render_markdown  # noqa: E402
from techdebt_ai.schemas import Assessment, Flag, ReviewReport, TechInput  # noqa: E402

COLORS = {Flag.RED: "#d93025", Flag.AMBER: "#f29900", Flag.GREEN: "#188038", Flag.UNKNOWN: "#80868b"}
SAMPLE = Path(__file__).resolve().parent.parent / "sample_techs.txt"

st.set_page_config(page_title="TechDebt AI", page_icon="🧭", layout="wide")
st.title("🧭 TechDebt AI")
st.caption("Technology debt review: current public evidence (Firecrawl) + previous assessments (Memento) + LLM explanation.")

settings = Settings.from_env()

with st.sidebar:
    st.subheader("Run settings")
    use_llm = st.toggle("Use LLM", value=settings.llm_provider != "none",
                        help="Off = rules-only analysis (no LLM calls).")
    st.write(f"LLM provider: `{settings.llm_provider}`")
    st.write(f"Memory backend: `{settings.memory_backend}`")
    st.write(f"Max pages / technology: `{settings.max_pages_per_tech}`")
    loaded = [name for name, v in [("Firecrawl", settings.firecrawl_api_key), ("Anthropic", settings.anthropic_api_key),
                                   ("OpenAI", settings.openai_api_key)] if v]
    st.write("Keys loaded: " + (", ".join(loaded) or "none"))

default_text = SAMPLE.read_text(encoding="utf-8") if SAMPLE.exists() else "django 4.2\nreact 17\nlog4j 2.14\npython 3.8"
text = st.text_area("Technologies (one per line, e.g. `django 4.2`)", value=default_text, height=180)
techs = TechInput.parse_many(text)
st.write(f"{len(techs)} technologies: " + ", ".join(f"`{t.label}`" for t in techs))

if st.button("Run review", type="primary", disabled=not techs):
    pipeline = ReviewPipeline.from_settings(settings, use_llm=use_llm)
    bar = st.progress(0.0, text="Starting…")
    report = pipeline.run(techs, progress=lambda i, n, label: bar.progress((i - 1) / n, text=f"[{i}/{n}] {label}"))
    bar.progress(1.0, text="Done")
    st.session_state["report"] = report
    st.session_state["memory_name"] = pipeline.memory.name

report: ReviewReport | None = st.session_state.get("report")


def card(a: Assessment) -> None:
    color = COLORS[a.flag]
    with st.container(border=True):
        st.markdown(
            f"<div style='border-left:6px solid {color};padding-left:10px'>"
            f"<span style='color:{color};font-weight:700'>{flag_label(a.flag)}</span> &nbsp; "
            f"<b>{a.name} {a.version_in_use or ''}</b> &nbsp;·&nbsp; action: <code>{a.suggested_action.value}</code>"
            f" &nbsp;·&nbsp; priority {a.priority}</div>",
            unsafe_allow_html=True,
        )
        st.markdown(f"**Why:** {a.flag_reason}")
        st.markdown(f"**Since last review:** {a.change_since_last or 'n/a'}")
        c1, c2 = st.columns(2)
        c1.markdown(f"- **Latest version:** {claim_md(a.latest_version)}\n- **Version gap:** {a.version_gap}\n"
                    f"- **Last release:** {claim_md(a.last_release_date)}")
        c2.markdown(f"- **Maintenance:** {claim_md(a.maintenance_activity)}\n- **EOL:** {claim_md(a.eol_date)}\n"
                    f"- **Vulnerabilities:** {len(a.vulnerabilities)}")
        with st.expander("Evidence, signals and vulnerabilities"):
            for v in a.vulnerabilities:
                st.markdown(f"- {v.id} ({v.severity}) — {v.summary} [source]({v.source_url})")
            for s in a.signals:
                icon = {True: "⚠️", False: "✅", None: "❔"}[s.triggered]
                st.markdown(f"{icon} **{s.name}** — {s.detail}" + (f" [source]({s.source_url})" if s.source_url else ""))
            st.markdown("**Sources:**\n" + "\n".join(f"- {u}" for u in a.sources) if a.sources else "_No sources scraped._")
            for n in a.notes:
                st.caption(n)


if report:
    st.divider()
    counts = {f: sum(a.flag == f for a in report.assessments) for f in Flag}
    cols = st.columns(4)
    for col, f in zip(cols, (Flag.RED, Flag.AMBER, Flag.GREEN, Flag.UNKNOWN)):
        col.metric(flag_label(f), counts[f])

    for w in report.warnings:
        st.warning(w)
    for f in report.failures:
        st.error(f"{f.tech} failed during {f.stage}: {f.error}")

    st.subheader("Changed since last review")
    if report.changed:
        for d in report.changed:
            st.markdown(f"- **{d.name}**: {d.summary}")
    else:
        st.info("No changes since the previous review (or this is the first review).")

    st.subheader("Needs attention")
    if not report.needs_attention:
        st.success("Nothing needs attention.")
    for a in report.needs_attention:
        card(a)

    healthy = [a for a in report.assessments if a.flag == Flag.GREEN]
    if healthy:
        st.subheader("Healthy")
        for a in healthy:
            card(a)

    st.download_button(
        "⬇️ Download Markdown report",
        data=render_markdown(report),
        file_name=f"techdebt-review-{datetime.now():%Y%m%d-%H%M}.md",
        mime="text/markdown",
    )
    st.caption(f"Memory backend used: {st.session_state.get('memory_name')}")
