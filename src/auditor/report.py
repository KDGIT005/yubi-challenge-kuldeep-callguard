"""Self-contained static HTML audit report generator (stdlib only, offline-safe, I6 PII-safe)."""

from __future__ import annotations

import html
import json
from collections import defaultdict
from pathlib import Path

from auditor.masking import mask_identifier, mask_pii
from auditor.store import AuditStore


def _build_aggregates(rows: list[dict]) -> dict:
    totals = {
        "stored_total": len(rows),
        "PASS": 0,
        "FAIL": 0,
        "HUMAN_REVIEW": 0,
        "quarantined": 0,
        "conflicts": 0,
    }
    by_rule: dict[str, dict] = {}
    by_agent: dict[str, dict] = defaultdict(
        lambda: {"total": 0, "PASS": 0, "FAIL": 0, "HUMAN_REVIEW": 0, "findings": 0}
    )

    drilldown: list[dict] = []
    for row in rows:
        verdict = row["verdict"]
        if verdict in totals:
            totals[verdict] += 1
        if row["quarantined"]:
            totals["quarantined"] += 1
        if row["conflict_flag"]:
            totals["conflicts"] += 1

        safe_call_id = mask_identifier(row["call_id"])
        safe_agent_id = mask_identifier(row["agent_id"])
        ag = by_agent[safe_agent_id]
        ag["total"] += 1
        if verdict in ag:
            ag[verdict] += 1

        safe_findings: list[dict] = []
        for f in row["findings"]:
            rid = f["rule_id"]
            if rid not in by_rule:
                by_rule[rid] = {
                    "rule_id": rid,
                    "severity": f["severity"],
                    "CONFIRMED": 0,
                    "UNCERTAIN": 0,
                    "total": 0,
                }
            by_rule[rid][f["confidence"]] += 1
            by_rule[rid]["total"] += 1
            ag["findings"] += 1
            safe_findings.append({
                "rule_id": rid,
                "severity": f["severity"],
                "confidence": f["confidence"],
                "turn_index": f["turn_index"],
                "evidence": mask_pii(f["evidence"]),
            })

        drilldown.append({
            "call_id": safe_call_id,
            "agent_id": safe_agent_id,
            "policy_version": row["policy_version"],
            "verdict": verdict,
            "quarantined": bool(row["quarantined"]),
            "conflict_flag": bool(row["conflict_flag"]),
            "findings": safe_findings,
        })

    rule_rows = sorted(by_rule.values(), key=lambda r: (-r["total"], r["rule_id"]))
    agent_rows = sorted(
        ({"agent_id": k, **v} for k, v in by_agent.items()),
        key=lambda a: (-a["FAIL"], -a["HUMAN_REVIEW"], a["agent_id"]),
    )
    return {
        "totals": totals,
        "by_rule": rule_rows,
        "by_agent": agent_rows,
        "drilldown": drilldown,
    }


def render_html_report(agg: dict, *, title: str = "Voice Agent Safety & Compliance Audit Report") -> str:
    totals = agg["totals"]
    total = max(totals["stored_total"], 1)
    pass_pct = round(100.0 * totals["PASS"] / total, 1)
    fail_pct = round(100.0 * totals["FAIL"] / total, 1)
    rev_pct = round(100.0 * totals["HUMAN_REVIEW"] / total, 1)

    rule_trs = "\n".join(
        f"<tr>"
        f"<td><strong>{html.escape(r['rule_id'])}</strong></td>"
        f"<td><span class='badge sev-{html.escape(r['severity'])}'>{html.escape(r['severity'])}</span></td>"
        f"<td>{r['CONFIRMED']}</td>"
        f"<td>{r['UNCERTAIN']}</td>"
        f"<td><strong>{r['total']}</strong></td>"
        f"</tr>"
        for r in agg["by_rule"]
    ) or "<tr><td colspan='5' class='muted'>No findings recorded.</td></tr>"

    agent_trs = "\n".join(
        f"<tr>"
        f"<td><strong>{html.escape(a['agent_id'])}</strong></td>"
        f"<td>{a['total']}</td>"
        f"<td>{a['PASS']}</td>"
        f"<td class='bad'>{a['FAIL']}</td>"
        f"<td class='warn'>{a['HUMAN_REVIEW']}</td>"
        f"<td>{a['findings']}</td>"
        f"<td>{round(100.0 * a['FAIL'] / max(a['total'], 1), 1)}%</td>"
        f"</tr>"
        for a in agg["by_agent"]
    ) or "<tr><td colspan='7' class='muted'>No agent calls recorded.</td></tr>"

    # Escape <, >, & inside embedded JSON to prevent HTML/script injection
    safe_json = (
        json.dumps(agg["drilldown"], ensure_ascii=False)
        .replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
    )
    rule_options = "\n".join(
        f"<option value='{html.escape(r['rule_id'])}'>{html.escape(r['rule_id'])}</option>"
        for r in agg["by_rule"]
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)}</title>
<style>
  :root {{
    --bg: #0f172a; --card: #1e293b; --border: #334155; --text: #f1f5f9;
    --muted: #94a3b8; --pass: #16a34a; --fail: #dc2626; --review: #d97706; --accent: #38bdf8;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
         background: var(--bg); color: var(--text); line-height: 1.5; padding: 24px; }}
  .wrap {{ max-width: 1200px; margin: 0 auto; }}
  h1 {{ margin: 0 0 4px; font-size: 1.6rem; }}
  .sub {{ color: var(--muted); font-size: 0.9rem; margin-bottom: 20px; }}
  .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 18px; }}
  .kpi {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 14px; }}
  .kpi .lbl {{ color: var(--muted); font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; }}
  .kpi .val {{ font-size: 1.6rem; font-weight: 700; margin-top: 4px; }}
  .bar {{ display: flex; height: 14px; border-radius: 999px; overflow: hidden; background: #0b1220; margin-bottom: 24px; border: 1px solid var(--border); }}
  .seg-pass {{ background: var(--pass); }}
  .seg-rev {{ background: var(--review); }}
  .seg-fail {{ background: var(--fail); }}
  .grid2 {{ display: grid; grid-template-columns: 1fr 1fr; gap: 18px; margin-bottom: 22px; }}
  @media (max-width: 850px) {{ .grid2 {{ grid-template-columns: 1fr; }} }}
  .panel {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 16px; overflow-x: auto; }}
  .panel h2 {{ margin: 0 0 12px; font-size: 1.05rem; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.88rem; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ color: var(--muted); font-weight: 600; font-size: 0.78rem; text-transform: uppercase; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.74rem; font-weight: 600; }}
  .verdict-PASS {{ background: rgba(22,163,74,0.2); color: #4ade80; }}
  .verdict-FAIL {{ background: rgba(220,38,38,0.2); color: #f87171; }}
  .verdict-HUMAN_REVIEW {{ background: rgba(217,119,6,0.2); color: #fbbf24; }}
  .sev-CRITICAL {{ background: rgba(220,38,38,0.2); color: #fca5a5; }}
  .sev-MAJOR {{ background: rgba(217,119,6,0.2); color: #fcd34d; }}
  .sev-MINOR {{ background: rgba(56,189,248,0.2); color: #7dd3fc; }}
  .bad {{ color: #f87171; font-weight: 600; }}
  .warn {{ color: #fbbf24; font-weight: 600; }}
  .good {{ color: #4ade80; font-weight: 600; }}
  .muted {{ color: var(--muted); }}
  .filters {{ display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 12px; }}
  input, select {{ background: #0f172a; color: var(--text); border: 1px solid var(--border);
                   border-radius: 6px; padding: 6px 10px; font-size: 0.88rem; }}
  .ev {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.8rem;
         background: #0f172a; padding: 4px 8px; border-radius: 6px; margin-top: 4px; display: block; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>{html.escape(title)}</h1>
  <div class="sub">Offline deterministic audit report · Text transcripts only (audio/STT out of scope) · Raw PII masked (I6)</div>

  <div class="kpis">
    <div class="kpi"><div class="lbl">Total Stored</div><div class="val">{totals['stored_total']}</div></div>
    <div class="kpi"><div class="lbl">PASS</div><div class="val good">{totals['PASS']} <small class="muted">({pass_pct}%)</small></div></div>
    <div class="kpi"><div class="lbl">FAIL</div><div class="val bad">{totals['FAIL']} <small class="muted">({fail_pct}%)</small></div></div>
    <div class="kpi"><div class="lbl">HUMAN_REVIEW</div><div class="val warn">{totals['HUMAN_REVIEW']} <small class="muted">({rev_pct}%)</small></div></div>
    <div class="kpi"><div class="lbl">Quarantined</div><div class="val">{totals['quarantined']}</div></div>
    <div class="kpi"><div class="lbl">Conflicts</div><div class="val">{totals['conflicts']}</div></div>
  </div>

  <div class="bar" title="PASS {pass_pct}% | HUMAN_REVIEW {rev_pct}% | FAIL {fail_pct}%">
    <div class="seg-pass" style="width:{pass_pct}%"></div>
    <div class="seg-rev" style="width:{rev_pct}%"></div>
    <div class="seg-fail" style="width:{fail_pct}%"></div>
  </div>

  <div class="grid2">
    <div class="panel">
      <h2>Violations by Rule</h2>
      <table>
        <thead><tr><th>Rule</th><th>Severity</th><th>Confirmed</th><th>Uncertain</th><th>Total</th></tr></thead>
        <tbody>{rule_trs}</tbody>
      </table>
    </div>
    <div class="panel">
      <h2>Breakdown by Agent</h2>
      <table>
        <thead><tr><th>Agent</th><th>Calls</th><th>Pass</th><th>Fail</th><th>Review</th><th>Findings</th><th>Fail %</th></tr></thead>
        <tbody>{agent_trs}</tbody>
      </table>
    </div>
  </div>

  <div class="panel">
    <h2>Call Drill-Down (Masked Evidence)</h2>
    <div class="filters">
      <input id="qCall" type="search" placeholder="Search call_id or agent_id...">
      <select id="fVerdict">
        <option value="">All Verdicts</option>
        <option value="FAIL">FAIL</option>
        <option value="HUMAN_REVIEW">HUMAN_REVIEW</option>
        <option value="PASS">PASS</option>
      </select>
      <select id="fRule">
        <option value="">All Rules</option>
        {rule_options}
      </select>
      <span id="matchCount" class="muted" style="align-self:center;"></span>
    </div>
    <table>
      <thead><tr><th>Call ID</th><th>Agent</th><th>Verdict</th><th>Findings &amp; Masked Evidence</th></tr></thead>
      <tbody id="drillBody"></tbody>
    </table>
  </div>
</div>

<script>
const ROWS = {safe_json};
const esc = (s) => String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");
function render() {{
  const q = document.getElementById("qCall").value.trim().toLowerCase();
  const v = document.getElementById("fVerdict").value;
  const r = document.getElementById("fRule").value;
  const matched = ROWS.filter(row => {{
    if (v && row.verdict !== v) return false;
    if (r && !row.findings.some(f => f.rule_id === r)) return false;
    if (q && !(row.call_id.toLowerCase().includes(q) || row.agent_id.toLowerCase().includes(q))) return false;
    return true;
  }});
  const limit = 300;
  const shown = matched.slice(0, limit);
  document.getElementById("matchCount").textContent = matched.length > limit
    ? `Showing ${{limit}} of ${{matched.length}} matching calls`
    : `${{matched.length}} matching calls`;
  document.getElementById("drillBody").innerHTML = shown.map(row => {{
    const flags = (row.quarantined ? " <span class='badge sev-MAJOR'>QUARANTINED</span>" : "")
                + (row.conflict_flag ? " <span class='badge sev-CRITICAL'>CONFLICT</span>" : "");
    const fHtml = row.findings.length
      ? row.findings.map(f =>
          `<div><strong>${{esc(f.rule_id)}}</strong> · ${{esc(f.severity)}} · ${{esc(f.confidence)}}${{f.turn_index !== null ? " · turn " + f.turn_index : ""}}<code class="ev">${{esc(f.evidence)}}</code></div>`
        ).join("")
      : "<span class='muted'>No violations</span>";
    return `<tr><td><strong>${{esc(row.call_id)}}</strong>${{flags}}</td><td>${{esc(row.agent_id)}}</td><td><span class="badge verdict-${{esc(row.verdict)}}">${{esc(row.verdict)}}</span></td><td>${{fHtml}}</td></tr>`;
  }}).join("");
}}
["qCall","fVerdict","fRule"].forEach(id => document.getElementById(id).addEventListener("input", render));
render();
</script>
</body>
</html>
"""


def generate_report_from_db(db_path: str | Path, output_html_path: str | Path) -> Path:
    """Read stored audit rows from SQLite and write a static standalone HTML report."""
    with AuditStore(db_path) as store:
        rows = store.fetch_all_results()
    agg = _build_aggregates(rows)
    html_doc = render_html_report(agg)
    out = Path(output_html_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(html_doc, encoding="utf-8")
    return out
