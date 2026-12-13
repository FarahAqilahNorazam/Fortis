import html
import json
import os
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from engine import chat
from . import store
from .config import settings
from .cve_lookup import lookup_cve
_BRIEF_TRIGGERS = (
    "/brief",
    "/soc-brief",
    "/exec-summary",
    "soc brief",
    "generate soc brief",
    "create soc brief",
    "executive brief",
    "generate executive brief",
    "generate executive summary",
)
_CVE_PATTERN = re.compile(r"CVE-\d{4}-\d+", re.IGNORECASE)
_SOC_BRIEF_REGEX = re.compile(
    r"^(?:/(?:brief|soc-brief|exec-summary)\b|"
    r"(?:please\s+)?(?:(?:generate|create|write|make|export|show|give\s+me)\s+)?(?:a\s+|an\s+|the\s+)?"
    r"(?:soc\s+brief|soc\s+summary|executive\s+brief|exec\s+brief|executive\s+summary)\b)",
    re.IGNORECASE,
)


def is_soc_brief_request(message: str) -> bool:
    """Detect whether the analyst invoked the SOC Executive Brief command."""
    text = (message or "").strip()
    return bool(text and _SOC_BRIEF_REGEX.search(text))


def extract_focus_note(message: str) -> str:
    """Strip the trigger phrase and return any remaining analyst focus instructions."""
    return _SOC_BRIEF_REGEX.sub("", (message or "").strip()).strip(" :.-")

def extract_session_cves(
    turns: List[Dict[str, str]],
) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Scan all session turns for CVE IDs and resolve them deterministically
    against datasets/cve_dataset.json via lookup_cve()."""
    seen: List[str] = []
    for turn in turns:
        content = turn.get("content", "")
        for match in _CVE_PATTERN.findall(content):
            cve_id = match.upper()
            if cve_id not in seen:
                seen.append(cve_id)

    verified: List[Dict[str, Any]] = []
    unverified: List[str] = []
    for cve_id in seen:
        record = lookup_cve(cve_id)
        if record:
            verified.append(
                {
                    "cve_id": cve_id,
                    "severity": record.get("severity", "Unknown"),
                    "vendor": record.get("vendor", "Unknown"),
                    "description": record.get("description", ""),
                    "recommendation": record.get("recommendation", ""),
                }
            )
        else:
            unverified.append(cve_id)

    return verified, unverified


def _parse_llm_json(raw_text: str) -> Optional[Dict[str, Any]]:
    """Safely extract JSON from local llama-cpp output (handles markdown fences)."""
    if not raw_text:
        return None
    match = re.search(r"\{.*\}", raw_text, re.DOTALL)
    if not match:
        return None
    try:
        parsed = json.loads(match.group(0))
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        return None


def _build_fallback_summary(
    turns: List[Dict[str, str]],
    verified_cves: List[Dict[str, Any]],
    unverified_cves: List[str],
) -> Dict[str, Any]:
    """Deterministic fallback if the local LLM fails to return valid JSON."""
    user_queries = [
        t.get("content", "").strip()
        for t in turns
        if t.get("role") == "user" and not is_soc_brief_request(t.get("content", ""))
    ]
    topic_preview = user_queries[-1][:140] if user_queries else "Active SOC triage session."
    actions = [
        f"Remediate {c['cve_id']} ({c['vendor']} - {c['severity']}): {c['recommendation']}"
        for c in verified_cves
    ]
    if unverified_cves:
        actions.append(
            f"Verify unindexed CVEs against NVD/CISA KEV: {', '.join(unverified_cves)}"
        )
    if not actions:
        actions.append("Validate indicators of compromise and document containment status.")

    return {
        "executive_summary": (
            f"This SOC triage brief summarizes {len(turns)} conversation turns for the active "
            f"engagement (latest focus: '{topic_preview}'). "
            f"{len(verified_cves)} verified CVE(s) and {len(unverified_cves)} unindexed CVE(s) "
            f"were identified during analysis."
        ),
        "incident_scope": "Derived from interactive analyst triage session and local CVE dataset.",
        "soc_actions": actions[:5],
        "grounded_frameworks": [],
    }


async def _synthesize_executive_section(
    turns: List[Dict[str, str]],
    verified_cves: List[Dict[str, Any]],
    unverified_cves: List[str],
    focus_note: str = "",
) -> Dict[str, Any]:
    """Single constrained LLM call to summarize the SOC session without inventing CVEs
    or over-associating irrelevant security frameworks."""
    recent_turns = turns[-12:]
    transcript_lines = []
    for t in recent_turns:
        role = t.get("role", "user").upper()
        content = (t.get("content", "") or "").strip()[:500]
        if content:
            transcript_lines.append(f"[{role}]: {content}")

    cve_summary = (
        json.dumps(verified_cves, indent=2)
        if verified_cves
        else "None matched in local CVE dataset."
    )

    system_prompt = (
        "You are a senior SOC Lead writing a concise executive and triage handoff brief. "
        "STRICT RULES:\n"
        "1. Rely ONLY on the provided session transcript and Verified CVE JSON.\n"
        "2. Do NOT invent CVE IDs, CVSS scores, or vulnerabilities not present in the input.\n"
        "3. Include 'grounded_frameworks' ONLY if directly evidenced by the discussion (maximum 3 items; empty list [] if none).\n"
        "4. Return ONLY valid JSON with keys: "
        '"executive_summary" (string, 3-4 sentences), '
        '"incident_scope" (string, 1-2 sentences), '
        '"soc_actions" (list of 3-5 concise action strings), '
        '"grounded_frameworks" (list of strings, max 3).'
    )

    user_prompt = (
        f"Analyst Focus Note: {focus_note or 'General SOC triage brief'}\n\n"
        f"Verified CVEs:\n{cve_summary}\n\n"
        f"Unverified CVE IDs mentioned: {', '.join(unverified_cves) if unverified_cves else 'None'}\n\n"
        f"Recent Triage Transcript:\n" + "\n".join(transcript_lines)
    )

    try:
        raw_reply = await chat(
            [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ]
        )
        parsed = _parse_llm_json(raw_reply)
        if parsed and "executive_summary" in parsed:
            return {
                "executive_summary": str(parsed.get("executive_summary", "")).strip(),
                "incident_scope": str(parsed.get("incident_scope", "")).strip(),
                "soc_actions": [str(a) for a in parsed.get("soc_actions", [])][:5],
                "grounded_frameworks": [str(f) for f in parsed.get("grounded_frameworks", [])][:3],
            }
    except Exception:
        pass

    return _build_fallback_summary(turns, verified_cves, unverified_cves)


def _render_markdown(
    engagement_id: str,
    engagement: Dict[str, Any],
    timestamp: str,
    summary: Dict[str, Any],
    verified_cves: List[Dict[str, Any]],
    unverified_cves: List[str],
    turn_count: int,
) -> str:
    client = engagement.get("client_name", "N/A")
    name = engagement.get("name", engagement_id)

    lines = [
        f"# SOC Triage & Executive Brief: {name}",
        "",
        f"- **Client:** {client}",
        f"- **Engagement ID:** `{engagement_id}`",
        f"- **Generated (UTC):** {timestamp}",
        f"- **Session Turns Analysed:** {turn_count}",
        "",
        "## 1. Executive Summary",
        summary["executive_summary"],
        "",
        "## 2. Incident / Triage Scope",
        summary["incident_scope"],
        "",
        "## 3. Verified CVE Evidence (Local Dataset)",
    ]

    if verified_cves:
        lines.extend(
            [
                "| CVE ID | Severity | Vendor | Description | Recommended Action |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for c in verified_cves:
            lines.append(
                f"| `{c['cve_id']}` | **{c['severity']}** | {c['vendor']} | "
                f"{c['description']} | {c['recommendation']} |"
            )
    else:
        lines.append("_No verified CVEs from `datasets/cve_dataset.json` were referenced in this session._")

    if unverified_cves:
        lines.extend(
            [
                "",
                f"> **Unindexed CVE IDs (manual NVD/CISA check required):** {', '.join(unverified_cves)}",
            ]
        )

    lines.extend(["", "## 4. Prioritised SOC Next Actions"])
    for idx, action in enumerate(summary.get("soc_actions", []), start=1):
        lines.append(f"{idx}. {action}")

    frameworks = summary.get("grounded_frameworks", [])
    lines.extend(["", "## 5. Evidenced Framework Mapping"])
    if frameworks:
        for fw in frameworks:
            lines.append(f"- {fw}")
    else:
        lines.append("_No specific control mappings forced (anti-over-association guard active)._")

    return "\n".join(lines) + "\n"


def _render_html(
    engagement_id: str,
    engagement: Dict[str, Any],
    timestamp: str,
    summary: Dict[str, Any],
    verified_cves: List[Dict[str, Any]],
    unverified_cves: List[str],
    turn_count: int,
) -> str:
    esc = html.escape
    client = esc(str(engagement.get("client_name", "N/A")))
    name = esc(str(engagement.get("name", engagement_id)))

    if verified_cves:
        cve_rows = "\n".join(
            f"<tr><td><code>{esc(c['cve_id'])}</code></td>"
            f"<td><span class='badge sev-{esc(c['severity'].lower())}'>{esc(c['severity'])}</span></td>"
            f"<td>{esc(c['vendor'])}</td>"
            f"<td>{esc(c['description'])}</td>"
            f"<td>{esc(c['recommendation'])}</td></tr>"
            for c in verified_cves
        )
        cve_section = (
            "<table><thead><tr><th>CVE ID</th><th>Severity</th><th>Vendor</th>"
            "<th>Description</th><th>Recommendation</th></tr></thead>"
            f"<tbody>{cve_rows}</tbody></table>"
        )
    else:
        cve_section = "<p class='muted'>No verified CVEs from local dataset referenced in this session.</p>"

    unverified_html = (
        f"<p class='warn'><strong>Unindexed CVEs (verify via NVD/CISA):</strong> "
        f"{esc(', '.join(unverified_cves))}</p>"
        if unverified_cves
        else ""
    )

    actions_html = "".join(f"<li>{esc(a)}</li>" for a in summary.get("soc_actions", []))
    fw_list = summary.get("grounded_frameworks", [])
    fw_html = (
        "<ul>" + "".join(f"<li>{esc(f)}</li>" for f in fw_list) + "</ul>"
        if fw_list
        else "<p class='muted'>No specific control mappings forced (anti-over-association guard active).</p>"
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>SOC Executive Brief - {name}</title>
<style>
  body {{ font-family: Segoe UI, Arial, sans-serif; margin: 2rem auto; max-width: 960px; color: #1e293b; line-height: 1.5; background: #f8fafc; }}
  .card {{ background: #ffffff; border: 1px solid #cbd5e1; border-radius: 8px; padding: 1.5rem 2rem; box-shadow: 0 2px 6px rgba(0,0,0,0.05); }}
  h1 {{ margin-top: 0; color: #0f172a; border-bottom: 2px solid #0ea5e9; padding-bottom: 0.5rem; }}
  h2 {{ color: #0369a1; margin-top: 1.5rem; font-size: 1.15rem; }}
  .meta {{ display: flex; flex-wrap: wrap; gap: 1.5rem; background: #f1f5f9; padding: 0.75rem 1rem; border-radius: 6px; font-size: 0.9rem; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 0.75rem; font-size: 0.9rem; }}
  th, td {{ border: 1px solid #cbd5e1; padding: 0.5rem 0.75rem; text-align: left; vertical-align: top; }}
  th {{ background: #e2e8f0; }}
  .badge {{ padding: 0.15rem 0.5rem; border-radius: 4px; font-weight: 600; font-size: 0.8rem; background: #e2e8f0; }}
  .sev-critical {{ background: #fee2e2; color: #991b1b; }}
  .sev-high {{ background: #ffedd5; color: #9a3412; }}
  .sev-medium {{ background: #fef9c3; color: #854d0e; }}
  .warn {{ background: #fef3c7; border-left: 4px solid #f59e0b; padding: 0.6rem 0.9rem; border-radius: 4px; }}
  .muted {{ color: #64748b; font-style: italic; }}
</style>
</head>
<body>
<div class="card">
  <h1>SOC Triage &amp; Executive Brief: {name}</h1>
  <div class="meta">
    <div><strong>Client:</strong> {client}</div>
    <div><strong>Engagement:</strong> <code>{esc(engagement_id)}</code></div>
    <div><strong>Generated (UTC):</strong> {esc(timestamp)}</div>
    <div><strong>Turns Analysed:</strong> {turn_count}</div>
  </div>
  <h2>1. Executive Summary</h2>
  <p>{esc(summary['executive_summary'])}</p>
  <h2>2. Incident / Triage Scope</h2>
  <p>{esc(summary['incident_scope'])}</p>
  <h2>3. Verified CVE Evidence (Local Dataset)</h2>
  {cve_section}
  {unverified_html}
  <h2>4. Prioritised SOC Next Actions</h2>
  <ol>{actions_html}</ol>
  <h2>5. Evidenced Framework Mapping</h2>
  {fw_html}
</div>
</body>
</html>"""


async def generate_soc_brief(
    engagement_id: str,
    history_fallback: Optional[List[Dict[str, str]]] = None,
    focus_note: str = "",
) -> Dict[str, Any]:
    """Generate and persist a SOC Triage & Executive Brief from the engagement chat history."""
    engagement = store.get_engagement(engagement_id) or {"name": engagement_id, "client_name": "N/A"}
    turns = store.get_chat_history(engagement_id, limit=200) or (history_fallback or [])
    if not turns:
        return {
            "empty": True,
            "reply": (
                "No chat history found for this engagement yet. "
                "Ask Fortis a security or CVE question first, then run `/brief`."
            ),
        }

    verified_cves, unverified_cves = extract_session_cves(turns)
    summary = await _synthesize_executive_section(
        turns, verified_cves, unverified_cves, focus_note=focus_note
    )

    now = datetime.now(timezone.utc)
    timestamp_display = now.strftime("%Y-%m-%d %H:%M:%S UTC")
    timestamp_file = now.strftime("%Y%m%d_%H%M%S")
    safe_id = re.sub(r"[^a-zA-Z0-9_-]", "_", engagement_id)

    md_filename = f"soc_brief_{safe_id}_{timestamp_file}.md"
    html_filename = f"soc_brief_{safe_id}_{timestamp_file}.html"

    os.makedirs(settings.report_dir, exist_ok=True)
    md_content = _render_markdown(
        engagement_id, engagement, timestamp_display, summary, verified_cves, unverified_cves, len(turns)
    )
    html_content = _render_html(
        engagement_id, engagement, timestamp_display, summary, verified_cves, unverified_cves, len(turns)
    )

    with open(os.path.join(settings.report_dir, md_filename), "w", encoding="utf-8") as f:
        f.write(md_content)
    with open(os.path.join(settings.report_dir, html_filename), "w", encoding="utf-8") as f:
        f.write(html_content)

    inline_reply = (
        f"{md_content}\n---\n"
        f"**Saved Files:** `{md_filename}` & `{html_filename}`\n"
        f"- Browser View (HTML): `/chat/brief/view/{html_filename}`\n"
        f"- Download Markdown: `/report/download/{md_filename}`"
    )

    return {
        "empty": False,
        "md_filename": md_filename,
        "html_filename": html_filename,
        "view_url": f"/chat/brief/view/{html_filename}",
        "download_url": f"/report/download/{md_filename}",
        "verified_cve_count": len(verified_cves),
        "unverified_cve_count": len(unverified_cves),
        "reply": inline_reply,
    }