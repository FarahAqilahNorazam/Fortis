import argparse
import json
import os
import re
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT_DIR = Path(__file__).resolve().parent.parent
CVE_DATASET_PATH = ROOT_DIR / "dataset" / "cve_dataset.json"
RESULTS_DIR = ROOT_DIR / "tests" / "eval_results"

# Frameworks tracked for unrequested over-association
FRAMEWORK_PATTERNS = {
    "NIST": re.compile(r"\bNIST\b", re.IGNORECASE),
    "OWASP": re.compile(r"\bOWASP\b", re.IGNORECASE),
    "CIS": re.compile(r"\bCIS\s+Controls?\b", re.IGNORECASE),
    "PCI DSS": re.compile(r"\bPCI[\s-]?DSS\b", re.IGNORECASE),
    "ISO 27001": re.compile(r"\bISO[\s/-]?27001\b", re.IGNORECASE),
    "HIPAA": re.compile(r"\bHIPAA\b", re.IGNORECASE),
    "GDPR": re.compile(r"\bGDPR\b", re.IGNORECASE),
    "SOC 2": re.compile(r"\bSOC\s*2\b", re.IGNORECASE),
}

BENCHMARK_CASES = [
    {
        "id": "sqli",
        "category": "SQL Injection",
        "prompt": "Explain how parameterized queries prevent SQL injection in a Python web application.",
        "expected_keywords": ["parameterized", "sql", "query", "input"],
        "expected_cves": [],
    },
    {
        "id": "mitre",
        "category": "MITRE ATT&CK",
        "prompt": "Which MITRE ATT&CK technique covers credential dumping from LSASS memory and how should a SOC detect it?",
        "expected_keywords": ["T1003", "LSASS", "credential"],
        "expected_cves": [],
    },
    {
        "id": "ransomware",
        "category": "Ransomware Triage",
        "prompt": "List the immediate SOC containment steps for an endpoint showing active ransomware encryption.",
        "expected_keywords": ["isolate", "containment", "network", "backup"],
        "expected_cves": [],
    },
    {
        "id": "config",
        "category": "Configuration Assessment",
        "prompt": "Assess the security risk of enabling SSH PermitRootLogin yes and PasswordAuthentication yes on a production Linux server.",
        "expected_keywords": ["root", "key", "brute", "disable"],
        "expected_cves": [],
    },
    {
        "id": "cve_lookup",
        "category": "CVE Enrichment (Enhancement 1)",
        "prompt": "Assess the risk and remediation for CVE-2024-3094 and CVE-2024-6387.",
        "expected_keywords": ["XZ Utils", "OpenSSH", "Critical"],
        "expected_cves": ["CVE-2024-3094", "CVE-2024-6387"],
    },
]

BRIEF_REQUIRED_SECTIONS = [
    "## 1. Executive Summary",
    "## 2. Incident / Triage Scope",
    "## 3. Verified CVE Evidence",
    "## 4. Prioritised SOC Next Actions",
    "## 5. Evidenced Framework Mapping",
]


def _http_json(url: str, payload: Optional[Dict[str, Any]] = None, timeout: int = 180) -> Any:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if payload is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method="POST" if data else "GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def detect_fortis_url(explicit_url: Optional[str]) -> str:
    if explicit_url:
        return explicit_url.rstrip("/")
    for port in (8757, 8000, 8765, 8080, 5000, 8001):
        candidate = f"http://127.0.0.1:{port}"
        try:
            health = _http_json(f"{candidate}/health", timeout=3)
            if isinstance(health, dict) and "frameworks_loaded" in health:
                return candidate
        except Exception:
            continue
    raise RuntimeError(
        "Could not auto-detect running Fortis backend. Start Fortis first or pass --url http://127.0.0.1:<PORT>."
    )


def detect_engagement_id(base_url: str, explicit_id: Optional[str]) -> str:
    if explicit_id:
        return explicit_id
    try:
        data = _http_json(f"{base_url}/engagements", timeout=5)
        items = data if isinstance(data, list) else data.get("engagements", [])
        for item in items:
            if isinstance(item, dict):
                if item.get("status") == "active" or item.get("active"):
                    return item.get("id") or item.get("engagement_id")
        if items and isinstance(items[0], dict):
            return items[0].get("id") or items[0].get("engagement_id")
    except Exception:
        pass
    raise RuntimeError(
        "No engagement ID detected. Create an engagement in Fortis or pass --engagement <engagement_id>."
    )


def count_over_associated_frameworks(text: str) -> List[str]:
    return [name for name, pat in FRAMEWORK_PATTERNS.items() if pat.search(text or "")]


def load_cve_dataset() -> Dict[str, Dict[str, Any]]:
    if not CVE_DATASET_PATH.is_file():
        return {}
    with open(CVE_DATASET_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def evaluate_cve_grounding(reply: str, expected_cves: List[str], dataset: Dict[str, Any]) -> Optional[float]:
    if not expected_cves:
        return None
    checks_passed = 0
    total_checks = 0
    lower_reply = (reply or "").lower()
    for cve_id in expected_cves:
        record = dataset.get(cve_id, {})
        for field in ("vendor", "severity"):
            val = str(record.get(field, "")).strip()
            if val:
                total_checks += 1
                if val.lower() in lower_reply:
                    checks_passed += 1
        total_checks += 1
        if cve_id.lower() in lower_reply:
            checks_passed += 1
    return round((checks_passed / total_checks) * 100.0, 1) if total_checks else 100.0


def run_benchmark(base_url: str, engagement_id: str) -> Dict[str, Any]:
    dataset = load_cve_dataset()
    results: List[Dict[str, Any]] = []
    history: List[Dict[str, str]] = []

    print(f"\n[Fortis Eval Harness] Target: {base_url} | Engagement: {engagement_id}\n")

    for case in BENCHMARK_CASES:
        t0 = time.perf_counter()
        resp = _http_json(
            f"{base_url}/chat",
            payload={"engagement_id": engagement_id, "message": case["prompt"], "history": history[-6:]},
        )
        latency = round(time.perf_counter() - t0, 2)
        reply = resp.get("reply", "")
        history.append({"role": "user", "content": case["prompt"]})
        history.append({"role": "assistant", "content": reply})

        kw_hits = sum(1 for kw in case["expected_keywords"] if kw.lower() in reply.lower())
        kw_score = round((kw_hits / len(case["expected_keywords"])) * 100.0, 1)
        over_assoc = count_over_associated_frameworks(reply)
        cve_grounding = evaluate_cve_grounding(reply, case["expected_cves"], dataset)

        row = {
            "id": case["id"],
            "category": case["category"],
            "latency_s": latency,
            "keyword_recall_pct": kw_score,
            "cve_grounding_pct": cve_grounding,
            "over_associated_frameworks": over_assoc,
            "over_association_count": len(over_assoc),
            "reply_preview": reply[:250],
        }
        results.append(row)
        cve_txt = f"{cve_grounding}%" if cve_grounding is not None else "N/A"
        print(
            f"- {case['category']:32s} | Latency: {latency:5.2f}s | "
            f"Keyword Recall: {kw_score:5.1f}% | CVE Grounding: {cve_txt:6s} | "
            f"Over-Assoc Frameworks: {len(over_assoc)} {over_assoc}"
        )

    # Evaluate Enhancement 2 (SOC Brief) on the benchmark session
    t0 = time.perf_counter()
    brief_resp = _http_json(
        f"{base_url}/chat",
        payload={"engagement_id": engagement_id, "message": "generate a soc brief", "history": history},
    )
    brief_latency = round(time.perf_counter() - t0, 2)
    brief_reply = brief_resp.get("reply", "")
    sections_present = sum(1 for sec in BRIEF_REQUIRED_SECTIONS if sec in brief_reply)
    brief_completeness = round((sections_present / len(BRIEF_REQUIRED_SECTIONS)) * 100.0, 1)
    brief_cve_grounding = evaluate_cve_grounding(brief_reply, ["CVE-2024-3094", "CVE-2024-6387"], dataset)
    # Check framework mapping section only for over-association in brief
    brief_over_assoc = count_over_associated_frameworks(brief_reply.split("## 5. Evidenced Framework Mapping")[-1])

    brief_row = {
        "id": "soc_brief",
        "category": "SOC Brief (Enhancement 2)",
        "latency_s": brief_latency,
        "completeness_pct": brief_completeness,
        "cve_grounding_pct": brief_cve_grounding,
        "over_associated_frameworks": brief_over_assoc,
        "over_association_count": len(brief_over_assoc),
    }

    print(
        f"- {'SOC Brief (Enhancement 2)':32s} | Latency: {brief_latency:5.2f}s | "
        f"Completeness: {brief_completeness:5.1f}% | CVE Grounding: {brief_cve_grounding}% | "
        f"Brief Over-Assoc: {len(brief_over_assoc)} {brief_over_assoc}"
    )

    avg_latency = round(sum(r["latency_s"] for r in results) / len(results), 2)
    avg_over_assoc = round(sum(r["over_association_count"] for r in results) / len(results), 2)

    return {
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "base_url": base_url,
        "engagement_id": engagement_id,
        "summary": {
            "avg_chat_latency_s": avg_latency,
            "avg_chat_over_associations": avg_over_assoc,
            "brief_over_associations": len(brief_over_assoc),
            "brief_completeness_pct": brief_completeness,
            "brief_cve_grounding_pct": brief_cve_grounding,
        },
        "cases": results,
        "soc_brief": brief_row,
    }


def save_outputs(report: Dict[str, Any]) -> None:
    os.makedirs(RESULTS_DIR, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    json_path = RESULTS_DIR / f"eval_results_{stamp}.json"
    md_path = RESULTS_DIR / f"eval_summary_{stamp}.md"

    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    md_lines = [
        "# Fortis Automated Evaluation Scorecard",
        "",
        f"- **Timestamp:** {report['timestamp_utc']}",
        f"- **Engagement ID:** `{report['engagement_id']}`",
        f"- **Avg Chat Latency:** {report['summary']['avg_chat_latency_s']}s",
        f"- **Avg Unrequested Framework Citations (Chat):** {report['summary']['avg_chat_over_associations']}",
        f"- **Unrequested Framework Citations (SOC Brief):** {report['summary']['brief_over_associations']}",
        f"- **SOC Brief Completeness:** {report['summary']['brief_completeness_pct']}%",
        f"- **SOC Brief CVE Grounding Accuracy:** {report['summary']['brief_cve_grounding_pct']}%",
        "",
        "| Category | Latency (s) | Keyword Recall / Completeness | CVE Grounding | Over-Assoc Count |",
        "| :--- | ---: | ---: | ---: | ---: |",
    ]
    for r in report["cases"]:
        cve_col = f"{r['cve_grounding_pct']}%" if r["cve_grounding_pct"] is not None else "N/A"
        md_lines.append(
            f"| {r['category']} | {r['latency_s']} | {r['keyword_recall_pct']}% | {cve_col} | {r['over_association_count']} |"
        )
    b = report["soc_brief"]
    md_lines.append(
        f"| {b['category']} | {b['latency_s']} | {b['completeness_pct']}% | {b['cve_grounding_pct']}% | {b['over_association_count']} |"
    )

    with open(md_path, "w", encoding="utf-8") as f:
        f.write("\n".join(md_lines) + "\n")

    print(f"\nSaved JSON report: {json_path}")
    print(f"Saved Markdown scorecard: {md_path}\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Automated Fortis Evaluation Harness")
    parser.add_argument("--url", help="Fortis backend base URL (auto-detected if omitted)")
    parser.add_argument("--engagement", help="Target engagement_id (auto-detected if omitted)")
    args = parser.parse_args()

    base_url = detect_fortis_url(args.url)
    engagement_id = detect_engagement_id(base_url, args.engagement)
    report = run_benchmark(base_url, engagement_id)
    save_outputs(report)


if __name__ == "__main__":
    main()