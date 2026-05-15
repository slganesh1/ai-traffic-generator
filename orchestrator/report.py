"""
Load Test Report Generator
Aggregates per-protocol KPI data from completed stateful runs and renders
self-contained HTML reports (no external CDN dependencies) and JSON dumps.

Usage
─────
From code:
    from orchestrator.report import record_run, generate_report
    record_run("sip", target="10.0.0.1", ue_count=100, results=[...])
    html_path, json_path = generate_report()

From CLI:
    python -m orchestrator.report --out reports/

The HTML report contains:
  - Executive summary (total UEs, success rate, protocols tested)
  - Per-protocol KPI table with colour-coded pass/warn/fail cells
  - PPS / packets timeline sparkline chart (inline SVG)
  - MOS / CST / Drop rate from orchestrator.kpi (if populated)
  - Raw JSON data section (collapsible)
"""

from __future__ import annotations

import json
import os
import statistics
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

# ── Thread-safe run registry ──────────────────────────────────────────────────

_lock  = threading.Lock()
_runs: list[dict] = []          # one entry per protocol run (from run_stateful)
_meta: dict = {
    "started_at": None,         # first record_run call (ISO-8601)
    "test_name":  "Load Test",
}


def record_run(
    protocol:  str,
    target:    str,
    ue_count:  int,
    results:   list[dict],      # per-UE result dicts from _run_*_ue()
    exec_mode: str = "threaded",
) -> None:
    """
    Register the results of one stateful run.
    Called automatically by run_stateful() after each batch completes.
    """
    if not results:
        return

    ok_count  = sum(1 for r in results if r.get("ok"))
    err_count = ue_count - ok_count

    # Collect numeric KPI fields from each UE result (exclude non-numeric keys)
    _SKIP = {"ue", "state", "ok", "imsi", "msisdn", "guti", "error",
             "rrc", "bearer", "qci", "ip", "teid_ul", "teid_dl"}

    kpi_fields: dict[str, list[float]] = {}
    for r in results:
        for k, v in r.items():
            if k in _SKIP:
                continue
            try:
                kpi_fields.setdefault(k, []).append(float(v))
            except (TypeError, ValueError):
                pass

    # Build per-field stats (avg / min / max / p95)
    kpi_stats: dict[str, dict] = {}
    for field, vals in kpi_fields.items():
        if not vals:
            continue
        s   = sorted(vals)
        p95 = _percentile(s, 95)
        kpi_stats[field] = {
            "avg": round(statistics.mean(vals), 2),
            "min": round(min(vals), 2),
            "max": round(max(vals), 2),
            "p95": round(p95, 2),
            "n":   len(vals),
        }

    run_entry = {
        "protocol":  protocol.upper(),
        "target":    target,
        "ue_count":  ue_count,
        "ok":        ok_count,
        "errors":    err_count,
        "ssr_pct":   round(ok_count / ue_count * 100, 1) if ue_count > 0 else 0.0,
        "exec_mode": exec_mode,
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "kpi_stats": kpi_stats,
    }

    with _lock:
        if _meta["started_at"] is None:
            _meta["started_at"] = run_entry["timestamp"]
        _runs.append(run_entry)


def set_test_name(name: str) -> None:
    """Optionally label the test run for the report title."""
    with _lock:
        _meta["test_name"] = name


def clear() -> None:
    """Reset the report registry (call before a new test suite)."""
    with _lock:
        _runs.clear()
        _meta["started_at"] = None
        _meta["test_name"]  = "Load Test"


def get_runs() -> list[dict]:
    with _lock:
        return list(_runs)


# ── Percentile helper ─────────────────────────────────────────────────────────

def _percentile(sorted_data: list[float], p: int) -> float:
    if not sorted_data:
        return 0.0
    k   = (len(sorted_data) - 1) * p / 100.0
    lo  = int(k)
    hi  = min(lo + 1, len(sorted_data) - 1)
    return sorted_data[lo] + (sorted_data[hi] - sorted_data[lo]) * (k - lo)


# ── KPI colour coding ──────────────────────────────────────────────────────────

def _ssr_color(pct: float) -> str:
    if pct >= 99:  return "#22c55e"   # green
    if pct >= 90:  return "#f59e0b"   # amber
    return "#ef4444"                   # red


def _rtt_color(ms: float | None) -> str:
    if ms is None:  return ""
    if ms < 200:    return "#22c55e"
    if ms < 1000:   return "#f59e0b"
    return "#ef4444"


# ── JSON serialisation ────────────────────────────────────────────────────────

def generate_json(out_dir: str | Path = "reports") -> Path:
    """Write a JSON report and return the file path."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    from orchestrator.metrics import get_metrics
    from orchestrator.kpi import kpi as kpi_collector

    ts   = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = out_dir / f"report_{ts}.json"

    report = {
        "meta":     dict(_meta),
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "metrics":  get_metrics(),
        "kpis":     kpi_collector.get_kpis(),
        "runs":     get_runs(),
    }
    # Strip non-serialisable history entries if any
    report["metrics"].pop("history", None)

    path.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    return path


# ── HTML report ───────────────────────────────────────────────────────────────

def generate_html(out_dir: str | Path = "reports") -> Path:
    """Render a self-contained HTML report and return the file path."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    from orchestrator.metrics import get_metrics
    from orchestrator.kpi import kpi as kpi_collector

    metrics = get_metrics()
    kpis    = kpi_collector.get_kpis()
    runs    = get_runs()
    history = metrics.get("history", [])

    ts       = datetime.now().strftime("%Y%m%d_%H%M%S")
    gen_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    path     = out_dir / f"report_{ts}.html"

    # ── Executive summary numbers ──────────────────────────────────────────────
    total_ue   = sum(r["ue_count"] for r in runs)
    total_ok   = sum(r["ok"]       for r in runs)
    total_err  = sum(r["errors"]   for r in runs)
    overall_ssr = round(total_ok / total_ue * 100, 1) if total_ue > 0 else 0.0
    protocols   = sorted({r["protocol"] for r in runs})

    # ── Sparkline (inline SVG) ─────────────────────────────────────────────────
    sparkline_svg = _build_sparkline(history)

    # ── Per-protocol KPI table rows ───────────────────────────────────────────
    table_rows = _build_protocol_rows(runs)

    # ── MOS / CST / Drop section ───────────────────────────────────────────────
    mos_section = _build_mos_section(kpis)

    # ── Raw JSON data (collapsible) ────────────────────────────────────────────
    json_data = json.dumps({
        "runs":    runs,
        "metrics": {k: v for k, v in metrics.items() if k != "history"},
        "kpis":    kpis,
    }, indent=2, default=str)

    html = _HTML_TEMPLATE.format(
        test_name    = _meta.get("test_name", "Load Test"),
        gen_time     = gen_time,
        started_at   = _meta.get("started_at") or "—",
        total_ue     = f"{total_ue:,}",
        total_ok     = f"{total_ok:,}",
        total_err    = f"{total_err:,}",
        overall_ssr  = overall_ssr,
        ssr_color    = _ssr_color(overall_ssr),
        protocols    = ", ".join(protocols) if protocols else "—",
        packets_sent = f"{metrics.get('packets_sent', 0):,}",
        peak_pps     = f"{metrics.get('peak_pps', 0):,}",
        elapsed_s    = metrics.get("elapsed", "—"),
        sparkline    = sparkline_svg,
        table_rows   = table_rows,
        mos_section  = mos_section,
        json_data    = json_data,
    )

    path.write_text(html, encoding="utf-8")
    return path


# ── HTML sub-builders ─────────────────────────────────────────────────────────

def _build_sparkline(history: list[dict]) -> str:
    """Return an inline SVG sparkline of PPS over time."""
    if not history:
        return "<p style='color:#6b7280'>No PPS history available.</p>"

    pps_vals = [h.get("pps", 0) for h in history]
    peak     = max(pps_vals) or 1
    W, H     = 600, 80
    pts      = []
    n        = len(pps_vals)
    for i, v in enumerate(pps_vals):
        x = round(i / max(n - 1, 1) * W, 1)
        y = round(H - (v / peak * H * 0.9 + 4), 1)
        pts.append(f"{x},{y}")

    # Time labels (first and last)
    t_first = history[0].get("ts",  "")
    t_last  = history[-1].get("ts", "")

    return f"""
<svg width="{W}" height="{H + 20}" style="display:block;margin:0 auto"
     viewBox="0 0 {W} {H + 20}" xmlns="http://www.w3.org/2000/svg">
  <polyline points="{' '.join(pts)}"
            fill="none" stroke="#6366f1" stroke-width="2"
            stroke-linejoin="round" stroke-linecap="round"/>
  <text x="0"   y="{H + 16}" font-size="10" fill="#9ca3af">{t_first}</text>
  <text x="{W}" y="{H + 16}" font-size="10" fill="#9ca3af"
        text-anchor="end">{t_last}</text>
  <text x="{W}" y="12" font-size="10" fill="#9ca3af"
        text-anchor="end">peak {peak:,} pps</text>
</svg>"""


def _fmt(val, suffix="", na="—") -> str:
    if val is None:
        return na
    return f"{val}{suffix}"


def _build_protocol_rows(runs: list[dict]) -> str:
    """Build HTML table rows: one row per protocol run."""
    if not runs:
        return "<tr><td colspan='8' style='text-align:center;color:#6b7280'>No runs recorded.</td></tr>"

    rows = []
    for r in runs:
        ssr   = r["ssr_pct"]
        kpi   = r.get("kpi_stats", {})

        # Try to find a representative RTT field (first *_rtt_ms key)
        rtt_key = next((k for k in kpi if "rtt" in k and "avg" in str(kpi[k])), None)
        rtt_avg = kpi[rtt_key]["avg"] if rtt_key else None
        rtt_p95 = kpi[rtt_key]["p95"] if rtt_key else None

        # total_ms avg
        tot = kpi.get("total_ms", {})
        tot_avg = tot.get("avg") if tot else None

        ssr_style = f"background:{_ssr_color(ssr)};color:#fff;border-radius:4px;padding:2px 6px"
        rtt_style = f"color:{_rtt_color(rtt_avg)};font-weight:600" if rtt_avg else ""

        # Build per-KPI summary for tooltip (defensive — skip non-dict values)
        kpi_detail = " | ".join(
            f"{k}: avg={v['avg']} p95={v['p95']}"
            for k, v in list(kpi.items())[:6]
            if isinstance(v, dict) and "avg" in v and "p95" in v
        )

        rows.append(f"""
<tr title="{kpi_detail}">
  <td><strong>{r['protocol']}</strong></td>
  <td>{r['target']}</td>
  <td style="text-align:right">{r['ue_count']:,}</td>
  <td style="text-align:right">{r['ok']:,}</td>
  <td style="text-align:right">{r['errors']:,}</td>
  <td style="text-align:center"><span style="{ssr_style}">{ssr}%</span></td>
  <td style="text-align:right;{rtt_style}">{_fmt(rtt_avg, ' ms') if rtt_avg else '—'}</td>
  <td style="text-align:right">{_fmt(rtt_p95, ' ms') if rtt_p95 else '—'}</td>
  <td style="text-align:right">{_fmt(tot_avg, ' ms') if tot_avg else '—'}</td>
</tr>""")

    return "\n".join(rows)


def _build_mos_section(kpis: dict) -> str:
    """Build the MOS / CST / Drop KPI panel (from kpi.py)."""
    if not kpis or kpis.get("calls_attempted", 0) == 0:
        return "<p style='color:#6b7280'>No VoLTE / voice KPI data recorded.</p>"

    status = kpis.get("kpi_status", "N/A")
    status_colors = {"PASS": "#22c55e", "WARN": "#f59e0b", "FAIL": "#ef4444"}
    sc = status_colors.get(status, "#6b7280")

    return f"""
<table class="kpi-table">
  <thead><tr>
    <th>KPI</th><th>Value</th><th>Target</th><th>Status</th>
  </tr></thead>
  <tbody>
    <tr>
      <td>MOS (avg)</td>
      <td>{_fmt(kpis.get('mos_avg'))} — {kpis.get('mos_label','N/A')}</td>
      <td>≥ 3.5</td>
      <td style="color:{('#22c55e' if (kpis.get('mos_avg') or 0) >= 3.5 else '#ef4444')};font-weight:600">
        {'PASS' if (kpis.get('mos_avg') or 0) >= 3.5 else 'FAIL'}
      </td>
    </tr>
    <tr>
      <td>CST P95 (ms)</td>
      <td>{_fmt(kpis.get('cst_p95_ms'))} ms</td>
      <td>&lt; 2000 ms</td>
      <td style="color:{('#22c55e' if (kpis.get('cst_p95_ms') or 9999) < 2000 else '#ef4444')};font-weight:600">
        {'PASS' if (kpis.get('cst_p95_ms') or 9999) < 2000 else 'FAIL'}
      </td>
    </tr>
    <tr>
      <td>Drop Rate</td>
      <td>{kpis.get('drop_rate_pct', 0):.2f}%</td>
      <td>&lt; 2%</td>
      <td style="color:{('#22c55e' if kpis.get('drop_rate_pct', 0) < 2.0 else '#ef4444')};font-weight:600">
        {'PASS' if kpis.get('drop_rate_pct', 0) < 2.0 else 'FAIL'}
      </td>
    </tr>
    <tr>
      <td>SSR</td>
      <td>{kpis.get('ssr_pct', 0):.1f}%</td>
      <td>≥ 99%</td>
      <td style="color:{_ssr_color(kpis.get('ssr_pct', 0))};font-weight:600">
        {'PASS' if kpis.get('ssr_pct', 0) >= 99 else 'WARN' if kpis.get('ssr_pct',0) >= 90 else 'FAIL'}
      </td>
    </tr>
    <tr>
      <td>Calls Attempted / Completed</td>
      <td>{kpis.get('calls_attempted',0):,} / {kpis.get('calls_completed',0):,}</td>
      <td>—</td>
      <td style="color:{sc};font-weight:600">{status}</td>
    </tr>
  </tbody>
</table>"""


# ── Convenience entry point ───────────────────────────────────────────────────

def generate_report(out_dir: str | Path = "reports") -> tuple[Path, Path]:
    """
    Generate both HTML and JSON reports.
    Returns (html_path, json_path).
    """
    html_path = generate_html(out_dir)
    json_path = generate_json(out_dir)
    return html_path, json_path


# ── HTML template ──────────────────────────────────────────────────────────────

_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{test_name} — Load Test Report</title>
<style>
  *{{box-sizing:border-box;margin:0;padding:0}}
  body{{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;
        background:#0f172a;color:#e2e8f0;line-height:1.5;padding:24px}}
  h1{{font-size:1.6rem;font-weight:700;color:#f1f5f9}}
  h2{{font-size:1.1rem;font-weight:600;color:#94a3b8;margin:24px 0 10px}}
  .card{{background:#1e293b;border-radius:10px;padding:20px;margin-bottom:20px;
         border:1px solid #334155}}
  .summary-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px}}
  .stat{{background:#0f172a;border-radius:8px;padding:14px;text-align:center}}
  .stat .val{{font-size:1.8rem;font-weight:700;color:#f8fafc}}
  .stat .lbl{{font-size:.75rem;color:#64748b;margin-top:2px}}
  .kpi-table{{width:100%;border-collapse:collapse;font-size:.875rem}}
  .kpi-table th{{background:#0f172a;color:#94a3b8;padding:8px 12px;
                 text-align:left;font-weight:600;border-bottom:1px solid #334155}}
  .kpi-table td{{padding:8px 12px;border-bottom:1px solid #1e293b;vertical-align:middle}}
  .kpi-table tr:hover td{{background:#0f172a20}}
  details summary{{cursor:pointer;color:#6366f1;font-size:.85rem;padding:4px 0}}
  pre{{background:#0f172a;border-radius:6px;padding:14px;font-size:.75rem;
       overflow:auto;max-height:400px;color:#94a3b8;margin-top:8px}}
  .badge{{display:inline-block;border-radius:4px;padding:2px 8px;font-size:.75rem;
          font-weight:600}}
  footer{{color:#475569;font-size:.75rem;margin-top:24px;text-align:center}}
</style>
</head>
<body>

<div class="card">
  <h1>📊 {test_name}</h1>
  <p style="color:#64748b;font-size:.85rem;margin-top:4px">
    Generated {gen_time} &nbsp;·&nbsp; Test started {started_at}
    &nbsp;·&nbsp; Duration {elapsed_s}s
  </p>
</div>

<!-- Executive summary -->
<div class="card">
  <h2>Executive Summary</h2>
  <div class="summary-grid">
    <div class="stat">
      <div class="val">{total_ue}</div>
      <div class="lbl">Total UEs</div>
    </div>
    <div class="stat">
      <div class="val" style="color:#22c55e">{total_ok}</div>
      <div class="lbl">Successful</div>
    </div>
    <div class="stat">
      <div class="val" style="color:#ef4444">{total_err}</div>
      <div class="lbl">Errors</div>
    </div>
    <div class="stat">
      <div class="val" style="color:{ssr_color}">{overall_ssr}%</div>
      <div class="lbl">Overall SSR</div>
    </div>
    <div class="stat">
      <div class="val">{packets_sent}</div>
      <div class="lbl">Packets Sent</div>
    </div>
    <div class="stat">
      <div class="val">{peak_pps}</div>
      <div class="lbl">Peak PPS</div>
    </div>
    <div class="stat" style="grid-column:span 2">
      <div class="val" style="font-size:1rem">{protocols}</div>
      <div class="lbl">Protocols Tested</div>
    </div>
  </div>
</div>

<!-- PPS sparkline -->
<div class="card">
  <h2>Packets Per Second</h2>
  {sparkline}
</div>

<!-- Per-protocol KPI table -->
<div class="card">
  <h2>Per-Protocol Results</h2>
  <table class="kpi-table">
    <thead>
      <tr>
        <th>Protocol</th>
        <th>Target</th>
        <th style="text-align:right">UEs</th>
        <th style="text-align:right">OK</th>
        <th style="text-align:right">Err</th>
        <th style="text-align:center">SSR</th>
        <th style="text-align:right">RTT avg</th>
        <th style="text-align:right">RTT p95</th>
        <th style="text-align:right">Session total</th>
      </tr>
    </thead>
    <tbody>
      {table_rows}
    </tbody>
  </table>
</div>

<!-- VoLTE / Voice KPIs -->
<div class="card">
  <h2>Voice / VoLTE KPIs (3GPP TS 22.101 §25)</h2>
  {mos_section}
</div>

<!-- Raw JSON -->
<div class="card">
  <details>
    <summary>▶ Raw JSON data</summary>
    <pre>{json_data}</pre>
  </details>
</div>

<footer>
  AI Traffic Generator — Load Test Report &nbsp;·&nbsp; {gen_time}
</footer>

</body>
</html>"""


# ── CLI entry point ───────────────────────────────────────────────────────────

if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser(description="Generate load test report")
    ap.add_argument("--out",  default="reports", help="Output directory")
    ap.add_argument("--name", default="Load Test", help="Test name")
    args = ap.parse_args()

    set_test_name(args.name)
    html_p, json_p = generate_report(args.out)
    print(f"HTML → {html_p}")
    print(f"JSON → {json_p}")
