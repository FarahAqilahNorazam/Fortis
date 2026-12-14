import glob
import html
import json
import os
from pathlib import Path
from typing import Any, Dict, List

from .config import settings

ROOT_DIR = Path(__file__).resolve().parent.parent
EVAL_DIR = ROOT_DIR / "tests" / "eval_results"
CVE_DATASET_PATH = ROOT_DIR / "dataset" / "cve_dataset.json"


def _load_latest_eval() -> Dict[str, Any]:
    files = sorted(glob.glob(str(EVAL_DIR / "eval_results_*.json")))
    if not files:
        return {}
    try:
        with open(files[-1], "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def _count_reports() -> int:
    if not os.path.isdir(settings.report_dir):
        return 0
    exts = (".md", ".html", ".docx", ".pptx", ".pdf")
    return sum(1 for f in os.listdir(settings.report_dir) if f.lower().endswith(exts))


def _count_dataset_cves() -> int:
    if not CVE_DATASET_PATH.is_file():
        return 0
    try:
        with open(CVE_DATASET_PATH, "r", encoding="utf-8") as f:
            return len(json.load(f))
    except Exception:
        return 0


def render_dashboard_html() -> str:
    esc = html.escape
    report = _load_latest_eval()
    summary = report.get("summary", {})
    cases: List[Dict[str, Any]] = list(report.get("cases", []))
    if report.get("soc_brief"):
        cases.append(report["soc_brief"])

    reports_generated = _count_reports()
    queries_processed = len(cases)
    cve_queries = sum(1 for c in cases if c.get("cve_grounding_pct") is not None)
    avg_latency = summary.get("avg_chat_latency_s", 0.0)
    cve_grounding = summary.get("brief_cve_grounding_pct")
    hallucination_rate = f"{round(100.0 - float(cve_grounding), 1)}%" if cve_grounding is not None else "N/A"
    dataset_count = _count_dataset_cves()
    timestamp = esc(str(report.get("timestamp_utc", "Run tests/eval_harness.py to populate")))

    max_lat = max([float(c.get("latency_s", 0.0)) for c in cases] + [1.0])
    rows_html = ""
    for c in cases:
        lat = float(c.get("latency_s", 0.0))
        width_pct = min(100, int((lat / max_lat) * 100))
        score = c.get("keyword_recall_pct", c.get("completeness_pct", 0.0))
        cve_val = f"{c['cve_grounding_pct']}%" if c.get("cve_grounding_pct") is not None else "N/A"
        over = c.get("over_association_count", 0)
        rows_html += (
            f"<tr>"
            f"<td>{esc(str(c.get('category', '')))}</td>"
            f"<td><div class='bar-wrap'><div class='bar' style='width:{width_pct}%'></div><span>{lat:.2f}s</span></div></td>"
            f"<td>{score}%</td>"
            f"<td>{cve_val}</td>"
            f"<td>{over}</td>"
            f"</tr>"
        )

    if not rows_html:
        rows_html = "<tr><td colspan='5' class='muted'>No benchmark runs yet. Run <code>python tests/eval_harness.py</code> first.</td></tr>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Fortis — SOC Metrics Dashboard</title>
<style>
  body {{ font-family: Segoe UI, Arial, sans-serif; background: #0b1220; color: #e2e8f0; margin: 2rem auto; max-width: 1020px; padding: 0 1rem; }}
  h1 {{ margin: 0 0 0.25rem 0; font-size: 1.6rem; color: #f8fafc; }}
  .sub {{ color: #94a3b8; font-size: 0.9rem; margin-bottom: 1.5rem; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 1rem; margin-bottom: 1.75rem; }}
  .kpi {{ background: #111c33; border: 1px solid #1e293b; border-radius: 10px; padding: 1rem 1.2rem; }}
  .kpi .label {{ color: #94a3b8; font-size: 0.82rem; text-transform: uppercase; letter-spacing: 0.04em; }}
  .kpi .val {{ font-size: 1.8rem; font-weight: 700; color: #38bdf8; margin-top: 0.35rem; }}
  .kpi.good .val {{ color: #34d399; }}
  .panel {{ background: #111c33; border: 1px solid #1e293b; border-radius: 10px; padding: 1.25rem 1.5rem; }}
  h2 {{ margin: 0 0 1rem 0; font-size: 1.1rem; color: #f1f5f9; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.92rem; }}
  th, td {{ border-bottom: 1px solid #1e293b; padding: 0.65rem 0.75rem; text-align: left; }}
  th {{ color: #94a3b8; font-weight: 600; }}
  .bar-wrap {{ display: flex; align-items: center; gap: 0.6rem; }}
  .bar {{ height: 10px; background: linear-gradient(90deg, #0ea5e9, #38bdf8); border-radius: 999px; min-width: 6px; }}
  .muted {{ color: #64748b; text-align: center; padding: 1.5rem; }}
</style>
</head>
<body>
  <h1>Fortis SOC Metrics &amp; Evaluation Dashboard</h1>
  <div class="sub">Last Benchmark: {timestamp} &bull; Local CVE Dataset Entries: {dataset_count}</div>

  <div class="grid">
    <div class="kpi"><div class="label">Reports &amp; Briefs Generated</div><div class="val">{reports_generated}</div></div>
    <div class="kpi"><div class="label">Benchmark Queries</div><div class="val">{queries_processed}</div></div>
    <div class="kpi"><div class="label">CVE Grounded Tests</div><div class="val">{cve_queries}</div></div>
    <div class="kpi"><div class="label">Avg Chat Response Time</div><div class="val">{avg_latency}s</div></div>
    <div class="kpi good"><div class="label">CVE Hallucination Rate</div><div class="val">{hallucination_rate}</div></div>
  </div>

  <div class="panel">
    <h2>Evaluation Breakdown by Category</h2>
    <table>
      <thead>
        <tr>
          <th>Category</th>
          <th>Latency</th>
          <th>Recall / Completeness</th>
          <th>CVE Grounding</th>
          <th>Over-Assoc Count</th>
        </tr>
      </thead>
      <tbody>{rows_html}</tbody>
    </table>
  </div>
</body>
</html>"""