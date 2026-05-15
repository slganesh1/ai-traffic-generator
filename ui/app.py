import streamlit as st
import threading
import time
import json
import os
import sys
import logging

logging.getLogger("streamlit.runtime.scriptrunner_utils.script_run_context").setLevel(logging.ERROR)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from orchestrator.controller import run_direct, run, session_mgr
from orchestrator.logger import get_logs, clear_logs
from orchestrator.metrics import get_metrics, reset as reset_metrics

import types as _types
if "__tg_ws__" not in sys.modules:
    _ws = _types.SimpleNamespace(result=None, error=None, done=False, count=0)
    sys.modules["__tg_ws__"] = _ws
_ws = sys.modules["__tg_ws__"]

if "__tg_prog__" not in sys.modules:
    _prog = _types.SimpleNamespace(
        label="", total=0, done=0, ok=0, err=0,
        pct=0.0, rate="", eta_s="", active=False,
    )
    sys.modules["__tg_prog__"] = _prog
_prog = sys.modules["__tg_prog__"]

st.set_page_config(
    page_title="TechTez — AI Traffic Generator",
    page_icon="📡",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ── TechTez Logo (white text version for dark header) ─────────────────────────
_LOGO_DARK = """<svg xmlns="http://www.w3.org/2000/svg" width="120" height="28" viewBox="0 0 174 40" fill="none">
  <path d="M94.1348 9.90015C97.4099 9.90015 99.805 10.9747 101.319 13.1228C102.156 14.329 102.605 15.5397 102.667 16.7546H98.5986C98.3345 15.8215 97.9958 15.1168 97.582 14.6414C96.8425 13.7964 95.7464 13.3738 94.2939 13.3738C92.8149 13.3738 91.648 13.9724 90.7939 15.1697C89.9399 16.3582 89.5127 18.0448 89.5127 20.2283C89.5127 22.4116 89.9625 24.0496 90.8604 25.1414C91.7672 26.2239 92.9158 26.7653 94.3066 26.7654C95.7329 26.7654 96.821 26.2983 97.5693 25.365C97.983 24.8632 98.3258 24.1104 98.5986 23.1072H102.627C102.275 25.229 101.376 26.9546 99.9326 28.2839C98.4799 29.6134 96.622 30.2781 94.3594 30.2781C91.5597 30.278 89.3591 29.3798 87.7568 27.5837C86.1545 25.7789 85.3525 23.3049 85.3525 20.1619C85.3526 16.7635 86.2644 14.1445 88.0869 12.3044C89.6716 10.7021 91.6874 9.90024 94.1348 9.90015ZM65.7686 13.7175H59.9443V29.7371H55.8506V13.7175H50V10.2703H65.7686V13.7175ZM82.5537 13.7175H72.252V17.8503H81.708V21.2312H72.252V26.2371H83.0283V29.7371H68.2773V10.2703H82.5537V13.7175ZM109.746 17.6921H117.354V10.2703H121.395V29.7371H117.354V21.0466H109.746V29.7371H105.719V10.2703H109.746V17.6921ZM139.434 13.7175H133.609V29.7371H129.516V13.7175H123.665V10.2703H139.434V13.7175ZM156.218 13.7175H145.917V17.8503H155.374V21.2312H145.917V26.2371H156.693V29.7371H141.942V10.2703H156.218V13.7175ZM173.613 13.532L163.431 26.3035H173.64V29.7371H158.492V26.3035L168.542 13.7175H158.742V10.2703H173.613V13.532Z" fill="white"/>
  <path d="M34.1384 0H5.86149C2.62428 0 0 2.61318 0 5.8367V34.1605C0 37.384 2.62428 39.9972 5.86149 39.9972H34.1384C37.3756 39.9972 39.9998 37.384 39.9998 34.1605V5.8367C39.9998 2.61318 37.3756 0 34.1384 0Z" fill="white" fill-opacity="0.2"/>
  <path d="M22.5574 21.5458C22.0535 21.5458 21.645 21.9118 21.645 22.3633V40H19.8203V22.3633C19.8203 21.009 21.0457 19.9111 22.5574 19.9111H39.9886V21.5458H22.5574Z" fill="white"/>
  <path d="M17.7823 18.2411C18.3176 18.2411 18.7516 17.8751 18.7516 17.4236V0H20.6901V17.4236C20.6901 18.7779 19.3883 19.8758 17.7823 19.8758H0.0136719V18.2411H17.7823Z" fill="white"/>
</svg>"""

_LOGO_BLUE = """<svg xmlns="http://www.w3.org/2000/svg" width="110" height="26" viewBox="0 0 174 40" fill="none">
  <path d="M94.1348 9.90015C97.4099 9.90015 99.805 10.9747 101.319 13.1228C102.156 14.329 102.605 15.5397 102.667 16.7546H98.5986C98.3345 15.8215 97.9958 15.1168 97.582 14.6414C96.8425 13.7964 95.7464 13.3738 94.2939 13.3738C92.8149 13.3738 91.648 13.9724 90.7939 15.1697C89.9399 16.3582 89.5127 18.0448 89.5127 20.2283C89.5127 22.4116 89.9625 24.0496 90.8604 25.1414C91.7672 26.2239 92.9158 26.7653 94.3066 26.7654C95.7329 26.7654 96.821 26.2983 97.5693 25.365C97.983 24.8632 98.3258 24.1104 98.5986 23.1072H102.627C102.275 25.229 101.376 26.9546 99.9326 28.2839C98.4799 29.6134 96.622 30.2781 94.3594 30.2781C91.5597 30.278 89.3591 29.3798 87.7568 27.5837C86.1545 25.7789 85.3525 23.3049 85.3525 20.1619C85.3526 16.7635 86.2644 14.1445 88.0869 12.3044C89.6716 10.7021 91.6874 9.90024 94.1348 9.90015ZM65.7686 13.7175H59.9443V29.7371H55.8506V13.7175H50V10.2703H65.7686V13.7175ZM82.5537 13.7175H72.252V17.8503H81.708V21.2312H72.252V26.2371H83.0283V29.7371H68.2773V10.2703H82.5537V13.7175ZM109.746 17.6921H117.354V10.2703H121.395V29.7371H117.354V21.0466H109.746V29.7371H105.719V10.2703H109.746V17.6921ZM139.434 13.7175H133.609V29.7371H129.516V13.7175H123.665V10.2703H139.434V13.7175ZM156.218 13.7175H145.917V17.8503H155.374V21.2312H145.917V26.2371H156.693V29.7371H141.942V10.2703H156.218V13.7175ZM173.613 13.532L163.431 26.3035H173.64V29.7371H158.492V26.3035L168.542 13.7175H158.742V10.2703H173.613V13.532Z" fill="#144CDD"/>
  <path d="M34.1384 0H5.86149C2.62428 0 0 2.61318 0 5.8367V34.1605C0 37.384 2.62428 39.9972 5.86149 39.9972H34.1384C37.3756 39.9972 39.9998 37.384 39.9998 34.1605V5.8367C39.9998 2.61318 37.3756 0 34.1384 0Z" fill="#144CDD"/>
  <path d="M22.5574 21.5458C22.0535 21.5458 21.645 21.9118 21.645 22.3633V40H19.8203V22.3633C19.8203 21.009 21.0457 19.9111 22.5574 19.9111H39.9886V21.5458H22.5574Z" fill="white"/>
  <path d="M17.7823 18.2411C18.3176 18.2411 18.7516 17.8751 18.7516 17.4236V0H20.6901V17.4236C20.6901 18.7779 19.3883 19.8758 17.7823 19.8758H0.0136719V18.2411H17.7823Z" fill="white"/>
</svg>"""

# ── GLOBAL CSS ────────────────────────────────────────────────────────────────
st.markdown("""
<style>
/* ═══ HIDE STREAMLIT CHROME — removes the blank strip at the top ═══ */
#MainMenu { visibility: hidden; }
header[data-testid="stHeader"] { display: none !important; height: 0 !important; }
[data-testid="stToolbar"]      { display: none !important; }
[data-testid="stDecoration"]   { display: none !important; }
[data-testid="stStatusWidget"] { display: none !important; }

/* ═══ REMOVE TOP DEAD-SPACE ═══ */
.block-container,
[data-testid="stMainBlockContainer"],
[data-testid="stMain"] > div:first-child {
    padding-top: 0.5rem !important;
    margin-top:  0       !important;
}

/* ═══ TIGHTEN SIDEBAR ELEMENT GAPS ═══ */
[data-testid="stSidebar"] .element-container,
[data-testid="stSidebar"] [data-testid="stVerticalBlock"] > div {
    margin-bottom: 0 !important;
    padding-bottom: 0 !important;
}
[data-testid="stSidebar"] [data-testid="stWidgetLabel"] {
    margin-bottom: 2px !important;
}
[data-testid="stSidebar"] .stSelectbox,
[data-testid="stSidebar"] .stTextInput,
[data-testid="stSidebar"] .stNumberInput,
[data-testid="stSidebar"] .stSlider,
[data-testid="stSidebar"] .stCheckbox,
[data-testid="stSidebar"] .stButton {
    margin-top: 0 !important;
    margin-bottom: 4px !important;
}
[data-testid="stSidebar"] .stButton { margin-bottom: 2px !important; }

/* ═══ FORCE LIGHT THEME ═══ */
html, body, [data-testid="stAppViewContainer"],
[data-testid="stMain"], .main, .block-container {
    background-color: #eef1f8 !important;
    color: #1e293b !important;
}

/* ═══ SIDEBAR ═══ */
[data-testid="stSidebar"] {
    background-color: #ffffff !important;
    border-right: 1px solid #e2e8f0 !important;
}
[data-testid="stSidebar"] * { color: #334155 !important; }
[data-testid="stSidebar"] label { color: #475569 !important; font-size: 0.8rem !important; }
[data-testid="stSidebar"] .stSelectbox > div > div,
[data-testid="stSidebar"] .stTextInput > div > div > input,
[data-testid="stSidebar"] .stNumberInput > div > div > input {
    background: #f8fafc !important; border: 1px solid #e2e8f0 !important;
    color: #1e293b !important; border-radius: 6px !important;
}
[data-testid="stSidebar"] .stButton > button {
    background: #2563eb !important; color: white !important;
    border: none !important; border-radius: 7px !important;
    font-weight: 600 !important; font-size: 0.85rem !important;
}
[data-testid="stSidebar"] .stButton > button:hover {
    background: #1d4ed8 !important;
}
[data-testid="stSidebar"] .stButton > button[kind="secondary"] {
    background: #f1f5f9 !important; color: #64748b !important;
    border: 1px solid #e2e8f0 !important;
}

/* Sidebar logo strip */
.sb-logo-strip {
    background: linear-gradient(135deg, #1e3a8a 0%, #1e40af 100%);
    margin: -1rem -1rem 1rem -1rem;
    padding: 14px 18px 12px;
    border-bottom: 3px solid #3b82f6;
}
.sb-logo-strip .tagline {
    color: rgba(255,255,255,0.55); font-size: 0.65rem;
    letter-spacing: 0.12em; text-transform: uppercase; margin-top: 5px;
}

/* Sidebar section labels */
.sb-label {
    color: #94a3b8 !important; font-size: 0.65rem !important;
    font-weight: 700 !important; letter-spacing: 0.1em !important;
    text-transform: uppercase !important;
    padding: 10px 0 3px !important;
    border-top: 1px solid #f1f5f9 !important;
    margin-top: 6px !important;
}

/* Status pill */
.status-pill {
    display: flex; align-items: center; gap: 8px;
    padding: 7px 12px; border-radius: 8px;
    font-size: 0.78rem; font-weight: 600; margin: 10px 0 6px;
}
.sp-idle    { background:#f1f5f9; color:#64748b; border:1px solid #e2e8f0; }
.sp-running { background:#f0fdf4; color:#16a34a; border:1px solid #86efac; animation:blink 1.2s infinite; }
.sp-done    { background:#eff6ff; color:#2563eb; border:1px solid #93c5fd; }
.sp-error   { background:#fef2f2; color:#dc2626; border:1px solid #fca5a5; }
.s-dot { width:8px; height:8px; border-radius:50%; flex-shrink:0; }
.sd-idle    { background:#94a3b8; }
.sd-running { background:#22c55e; box-shadow:0 0 5px #22c55e; }
.sd-done    { background:#3b82f6; box-shadow:0 0 5px #3b82f6; }
.sd-error   { background:#ef4444; box-shadow:0 0 5px #ef4444; }
@keyframes blink { 0%,100%{opacity:1} 50%{opacity:.5} }

/* Hint box */
.hint-box {
    background: #eff6ff; border-left: 3px solid #3b82f6;
    border-radius: 0 6px 6px 0; padding: 7px 11px;
    font-size: 0.74rem; color: #3b82f6; margin: 4px 0 10px; line-height: 1.5;
}

/* ═══ TOP NAV BAR ═══ */
.top-nav {
    background: linear-gradient(135deg, #1e3a8a 0%, #1e40af 100%);
    border-radius: 12px; margin-bottom: 18px;
    padding: 12px 22px;
    display: flex; align-items: center; justify-content: space-between;
    box-shadow: 0 4px 20px rgba(30,58,138,0.3);
}
.nav-left  { display:flex; align-items:center; gap:20px; }
.nav-title { color:white; font-size:1.1rem; font-weight:700; }
.nav-sub   { color:rgba(255,255,255,0.6); font-size:0.72rem; margin-top:2px; }
.nav-pills { display:flex; gap:6px; }
.nav-pill  {
    color:rgba(255,255,255,0.7); font-size:0.74rem; font-weight:500;
    padding:4px 12px; border-radius:20px; cursor:pointer;
    border:1px solid rgba(255,255,255,0.15);
}
.nav-pill.active { background:rgba(255,255,255,0.15); color:white; border-color:rgba(255,255,255,0.3); }
.nav-right { display:flex; align-items:center; gap:12px; }
.nav-stat  {
    text-align:center;
    background:rgba(255,255,255,0.1); border-radius:8px;
    padding:6px 14px; border:1px solid rgba(255,255,255,0.15);
}
.nav-stat-val { color:white; font-size:1.1rem; font-weight:800; line-height:1; }
.nav-stat-lbl { color:rgba(255,255,255,0.55); font-size:0.62rem; text-transform:uppercase; letter-spacing:.06em; }

/* ═══ KPI CARDS — fully coloured gradient ═══ */
.kpi-card {
    border-radius: 14px; padding: 20px 22px 16px;
    box-shadow: 0 4px 18px rgba(0,0,0,0.12);
    transition: transform .18s, box-shadow .18s;
    position: relative; overflow: hidden; color: white;
}
.kpi-card:hover { transform:translateY(-3px); box-shadow:0 8px 28px rgba(0,0,0,0.18); }
.kpi-card::after {
    content:""; position:absolute; right:-18px; top:-18px;
    width:80px; height:80px; border-radius:50%;
    background:rgba(255,255,255,0.08);
}
.kc-blue   { background: linear-gradient(135deg,#1d4ed8 0%,#3b82f6 100%); }
.kc-green  { background: linear-gradient(135deg,#15803d 0%,#22c55e 100%); }
.kc-teal   { background: linear-gradient(135deg,#0e7490 0%,#06b6d4 100%); }
.kc-orange { background: linear-gradient(135deg,#c2410c 0%,#f97316 100%); }
.kc-red    { background: linear-gradient(135deg,#b91c1c 0%,#ef4444 100%); }
.kc-purple { background: linear-gradient(135deg,#7e22ce 0%,#a855f7 100%); }
.kpi-icon  { font-size:1.6rem; opacity:.85; margin-bottom:10px; display:block; }
.kpi-val   { font-size:2.2rem; font-weight:900; color:white; line-height:1; }
.kpi-lbl   { font-size:0.68rem; font-weight:700; color:rgba(255,255,255,0.7);
             text-transform:uppercase; letter-spacing:.1em; margin-top:5px; }
.kpi-sub   { font-size:0.69rem; color:rgba(255,255,255,0.55); margin-top:8px; }

/* ═══ QUICK LAUNCH CARDS ═══ */
.ql-grid {
    display:grid; grid-template-columns:repeat(6,1fr);
    gap:10px; margin-bottom:20px;
}
.ql-card {
    border-radius:12px; padding:16px 12px 14px;
    text-align:center; cursor:pointer;
    box-shadow:0 3px 12px rgba(0,0,0,0.1);
    transition:transform .15s, box-shadow .15s;
    border:2px solid transparent;
}
.ql-card:hover { transform:translateY(-3px); box-shadow:0 6px 20px rgba(0,0,0,0.16); }
.ql-icon { font-size:1.8rem; margin-bottom:7px; display:block; }
.ql-name { font-size:0.72rem; font-weight:700; color:white; }
.ql-desc { font-size:0.62rem; color:rgba(255,255,255,0.65); margin-top:3px; }
.ql-5g     { background:linear-gradient(135deg,#1e40af,#3b82f6); }
.ql-volte  { background:linear-gradient(135deg,#c2410c,#f97316); }
.ql-core   { background:linear-gradient(135deg,#7e22ce,#a855f7); }
.ql-aaa    { background:linear-gradient(135deg,#0e7490,#06b6d4); }
.ql-iot    { background:linear-gradient(135deg,#15803d,#22c55e); }
.ql-load   { background:linear-gradient(135deg,#9f1239,#f43f5e); }

/* ═══ PANEL CARDS ═══ */
.panel {
    background: #ffffff; border-radius: 12px;
    border: 1px solid #e8edf5;
    box-shadow: 0 2px 10px rgba(0,0,0,0.05);
    padding: 18px 20px; margin-bottom: 16px;
}
.panel-header {
    display: flex; align-items: center; justify-content: space-between;
    margin-bottom: 14px; padding-bottom: 10px;
    border-bottom: 1px solid #f1f5f9;
}
.panel-title {
    font-size: 0.82rem; font-weight: 700; color: #374151;
    text-transform: uppercase; letter-spacing: 0.08em;
    display: flex; align-items: center; gap: 7px;
}
.pt-dot { width:7px; height:7px; border-radius:50%; flex-shrink:0; }
.pt-blue   { background:#3b82f6; }
.pt-green  { background:#22c55e; }
.pt-teal   { background:#06b6d4; }
.pt-orange { background:#f97316; }
.pt-purple { background:#a855f7; }
.panel-badge {
    font-size:0.68rem; font-weight:700; padding:3px 9px;
    border-radius:20px; background:#eff6ff; color:#2563eb;
}

/* ═══ PROTOCOL BADGES ═══ */
.proto-badge {
    display:inline-block; padding:2px 9px; border-radius:10px;
    font-size:0.67rem; font-weight:700; margin:2px 2px 2px 0;
    letter-spacing:.03em;
}
.b5g     { background:#eff6ff; color:#2563eb; }
.bvolte  { background:#fff7ed; color:#ea580c; }
.bsip    { background:#f0fdf4; color:#16a34a; }
.bgtp    { background:#faf5ff; color:#7c3aed; }
.battack { background:#fef2f2; color:#dc2626; }
.breplay { background:#f8fafc; color:#64748b; border:1px solid #e2e8f0; }
.bdiam   { background:#fdf4ff; color:#a21caf; }
.bpfcp   { background:#ecfdf5; color:#059669; }
.bngap   { background:#eff6ff; color:#0284c7; }
.bradius { background:#fffbeb; color:#d97706; }
.bldap   { background:#ecfeff; color:#0e7490; }
.bsmpp   { background:#fefce8; color:#a16207; }
.bmqtt   { background:#f0fdf4; color:#15803d; }

/* ═══ TERMINAL ═══ */
.terminal {
    background: #0f172a; border-radius: 8px;
    padding: 14px; font-family: 'Consolas','Courier New',monospace;
    font-size:0.74rem; line-height:1.7;
    max-height: 320px; overflow-y:auto;
    white-space:pre-wrap; word-break:break-all;
    border: 1px solid #e2e8f0;
}
.lINFO    { color:#60a5fa; }
.lWARNING { color:#fbbf24; }
.lERROR   { color:#f87171; }
.lDEBUG   { color:#334155; }
.lts      { color:#1e3a5f; }
.lcomp    { color:#334155; }

/* ═══ SCENARIO CARDS ═══ */
.sc-card {
    background:#ffffff; border:1px solid #e8edf5;
    border-radius:10px; padding:14px 16px; margin-bottom:10px;
    transition: box-shadow .2s, border-color .2s;
}
.sc-card:hover { box-shadow:0 4px 16px rgba(0,0,0,0.08); border-color:#3b82f6; }
.sc-title { color:#1e293b; font-size:0.88rem; font-weight:700; margin:5px 0 3px; }
.sc-desc  { color:#94a3b8; font-size:0.75rem; }

/* ═══ PROTOCOL LIST (sidebar-style table) ═══ */
.proto-list-item {
    display:flex; align-items:center; justify-content:space-between;
    padding:7px 0; border-bottom:1px solid #f1f5f9;
    font-size:0.78rem;
}
.pli-left  { display:flex; align-items:center; gap:10px; }
.pli-dot   { width:10px; height:10px; border-radius:2px; flex-shrink:0; }
.pli-name  { color:#334155; font-weight:500; }
.pli-count { color:#94a3b8; font-size:0.72rem; }
.pli-bar   { height:4px; border-radius:2px; min-width:4px; }

/* ═══ METRIC TABLE (like Top Protocol / Top QoE) ═══ */
.metric-table { width:100%; }
.mt-row {
    display:flex; align-items:center; justify-content:space-between;
    padding:8px 0; border-bottom:1px solid #f8fafc;
    font-size:0.8rem;
}
.mt-label { color:#334155; font-weight:500; }
.mt-val   { color:#1e293b; font-weight:700; }
.mt-bar-wrap { flex:1; margin:0 12px; height:5px; background:#f1f5f9; border-radius:3px; }
.mt-bar    { height:5px; border-radius:3px; }

/* ═══ OVERRIDES for Streamlit native widgets ═══ */
[data-testid="stMetric"]       { background:transparent !important; }
[data-testid="stMetricLabel"]  { color:#64748b !important; font-size:.72rem !important; }
[data-testid="stMetricValue"]  { color:#0f172a !important; font-size:1.4rem !important; }
[data-testid="stTabs"]         { border-bottom:1px solid #e2e8f0 !important; }
[data-testid="stTabs"] [role="tab"] { color:#64748b !important; font-size:0.82rem !important; }
[data-testid="stTabs"] [role="tab"][aria-selected="true"] {
    color:#2563eb !important; border-bottom-color:#2563eb !important;
}
.stDataFrame { border-radius:8px !important; overflow:hidden !important; }
[data-testid="stExpander"] { background:#ffffff !important; border:1px solid #e8edf5 !important; border-radius:8px !important; }
[data-testid="stExpander"] summary { color:#334155 !important; }
p, li, label, span, div { color:#334155; }
h1,h2,h3,h4,h5,h6 { color:#1e293b !important; }
.stAlert { border-radius:8px !important; }
[data-testid="stInfo"]    { background:#eff6ff !important; border:1px solid #bfdbfe !important; color:#1e40af !important; }
[data-testid="stSuccess"] { background:#f0fdf4 !important; border:1px solid #bbf7d0 !important; color:#166534 !important; }
[data-testid="stWarning"] { background:#fffbeb !important; border:1px solid #fde68a !important; color:#92400e !important; }
[data-testid="stError"]   { background:#fef2f2 !important; border:1px solid #fecaca !important; color:#991b1b !important; }
hr { border-color:#f1f5f9 !important; }

/* Streamlit caption text */
[data-testid="stCaptionContainer"] { color:#94a3b8 !important; }

/* Input / select overrides */
.stTextInput > div > div > input,
.stNumberInput > div > div > input,
.stSelectbox > div > div {
    background:#f8fafc !important; border:1px solid #e2e8f0 !important;
    color:#1e293b !important; border-radius:7px !important;
}

/* Main run button */
.stButton > button[kind="primary"] {
    background: linear-gradient(135deg,#2563eb,#1d4ed8) !important;
    color: white !important; border: none !important;
    border-radius: 8px !important; font-weight: 700 !important;
    box-shadow: 0 2px 8px rgba(37,99,235,.4) !important;
}
.stButton > button[kind="primary"]:hover { background:linear-gradient(135deg,#1d4ed8,#1e40af) !important; }

/* Scrollbar */
::-webkit-scrollbar { width:5px; height:5px; }
::-webkit-scrollbar-track { background:#f1f5f9; }
::-webkit-scrollbar-thumb { background:#cbd5e1; border-radius:3px; }
::-webkit-scrollbar-thumb:hover { background:#94a3b8; }
</style>
""", unsafe_allow_html=True)

# ── Thread-safe helpers ────────────────────────────────────────────────────────
def _sync_worker_state():
    if _ws.done:
        st.session_state.running    = False
        st.session_state.run_count  = _ws.count
        st.session_state.run_error  = _ws.error
        st.session_state.run_result = _ws.result
        _ws.done = False

def _launch(fn, *args):
    _ws.result = None; _ws.error = None; _ws.done = False
    st.session_state.running    = True
    st.session_state.run_error  = None
    st.session_state.run_result = None
    clear_logs(); reset_metrics()
    def _worker():
        try:    _ws.result = fn(*args)
        except Exception as exc: _ws.error = str(exc)
        finally: _ws.count += 1; _ws.done = True
    threading.Thread(target=_worker, daemon=True).start()

def _init():
    for k, v in dict(running=False, run_error=None, run_result=None,
                     last_scenario="—", run_count=0).items():
        if k not in st.session_state:
            st.session_state[k] = v
_init()
_sync_worker_state()

# ── Protocol & scenario data ───────────────────────────────────────────────────
PROTOCOLS = {
    "Basic":        [("UDP","UDP Blast","bgtp"),("TCP","TCP Blast","bgtp"),("ICMP","ICMP Ping","bgtp")],
    "Voice / IMS":  [("VOLTE","VoLTE Full Call","bvolte"),("SIP","SIP Dialog","bsip"),("RTP","RTP Stream","bsip")],
    "5G / NR":      [("5G","5G NAS","b5g"),("GTP","GTPv2-C","bgtp"),("NGAP","NGAP / N2","bngap"),("PFCP","PFCP / N4","bpfcp")],
    "Diameter/AAA": [("DIAMETER","Diameter S6a","bdiam"),("S6A","S6a alias","bdiam"),("GX","Diameter Gx","bdiam"),("RADIUS","RADIUS AAA","bradius")],
    "Messaging":    [("LDAP","LDAP Directory","bldap"),("SMPP","SMPP SMS","bsmpp"),("MQTT","MQTT IoT","bmqtt")],
    "TCP Emul.":    [("TCPSTACK","TCP Stack","bgtp")],
    "Special":      [("REPLAY","PCAP Replay","breplay")],
}
PROTO_HINTS = {
    "UDP":"Raw UDP packets — Port + Count are the main controls.",
    "TCP":"TCP connections with data — Port + Count.",
    "ICMP":"ICMP echo requests — Count = number of pings.",
    "VOLTE":"Full VoLTE call: NAS attach → GTP tunnel → SIP INVITE → RTP.",
    "SIP":"SIP REGISTER + INVITE + ACK + BYE dialog.",
    "RTP":"RTP audio stream — Port = RTP port, Count = packets.",
    "5G":"5G NAS Registration + PDU Session — UE Count = devices.",
    "GTP":"GTPv2-C Create/Modify/Delete Session flow.",
    "NGAP":"NGAP N2: NG Setup → Initial UE → Context Setup → Release.",
    "PFCP":"PFCP N4: Association → Session Establish → Modify → Delete.",
    "DIAMETER":"Diameter S6a: AIR → AIA → ULR → ULA → PUR flow.",
    "S6A":"Diameter S6a alias — MME → HSS auth.",
    "GX":"Diameter Gx: CCR-Initial → CCR-Update → CCR-Terminate.",
    "RADIUS":"RADIUS AAA: Access-Request + Accounting Start/Stop.",
    "LDAP":"LDAP: Bind → Search → Modify → Unbind.",
    "SMPP":"SMPP v3.4: Bind Transceiver → Submit SM × N → Unbind.",
    "MQTT":"MQTT v3.1.1: CONNECT → SUBSCRIBE → PUBLISH × N → DISCONNECT.",
    "TCPSTACK":"TCP stack emulation: 3-way handshake + data + FIN.",
    "REPLAY":"Replay a .pcap capture file packet by packet.",
}
BADGE = {
    "b5g":"5G NR","bvolte":"VoLTE","bsip":"SIP","bgtp":"GTP","battack":"LOAD",
    "breplay":"REPLAY","bdiam":"DIAM","bpfcp":"PFCP","bngap":"NGAP",
    "bradius":"RADIUS","bldap":"LDAP","bsmpp":"SMPP","bmqtt":"MQTT",
    "brtp":"WebRTC",
}
PROTO_COLORS = {
    "5G":"#3b82f6","GTP":"#7c3aed","VOLTE":"#ea580c","SIP":"#16a34a",
    "RTP":"#22c55e","NGAP":"#0284c7","PFCP":"#059669","DIAMETER":"#a21caf",
    "S6A":"#9333ea","GX":"#7c3aed","RADIUS":"#d97706","LDAP":"#0e7490",
    "SMPP":"#a16207","MQTT":"#15803d","UDP":"#6366f1","TCP":"#8b5cf6",
    "ICMP":"#06b6d4","TCPSTACK":"#64748b","REPLAY":"#94a3b8",
    "WEBRTC":"#0ea5e9","STUN":"#0284c7","TURN":"#0369a1","DTLS":"#7c3aed",
}
SCENARIOS = {
    "5G / NR": [
        dict(name="5G SA Registration",   badge="b5g",   desc="UE attach + PDU session",
             data=dict(mode="scenario",protocol="5G",ue_count=1,target="127.0.0.1")),
        dict(name="5G Mass Registration", badge="b5g",   desc="10 simultaneous UE registrations",
             data=dict(mode="scenario",protocol="5G",ue_count=10,target="127.0.0.1")),
    ],
    "VoLTE / IMS": [
        dict(name="VoLTE Full Call",  badge="bvolte",desc="Attach → GTP → SIP → RTP",
             data=dict(mode="scenario",protocol="VOLTE",ue_count=1,target="127.0.0.1")),
        dict(name="VoLTE 5 Calls",   badge="bvolte",desc="5 parallel VoLTE calls",
             data=dict(mode="scenario",protocol="VOLTE",ue_count=5,target="127.0.0.1")),
        dict(name="SIP REGISTER",    badge="bsip",  desc="Single UE SIP registration",
             data=dict(mode="scenario",protocol="SIP",ue_count=1,target="127.0.0.1")),
        dict(name="SIP INVITE Call", badge="bsip",  desc="REGISTER → INVITE → ACK",
             data=dict(mode="scenario",protocol="SIP",ue_count=2,target="127.0.0.1")),
    ],
    "Core Network": [
        dict(name="GTP Create Session", badge="bgtp", desc="GTPv2-C session lifecycle",
             data=dict(mode="scenario",protocol="GTP",ue_count=1,target="127.0.0.1")),
        dict(name="GTP Bulk (10)",      badge="bgtp", desc="10 GTP sessions concurrently",
             data=dict(mode="scenario",protocol="GTP",ue_count=10,target="127.0.0.1")),
        dict(name="PFCP N4 Session",    badge="bpfcp",desc="SMF → UPF session lifecycle",
             data=dict(mode="scenario",protocol="PFCP",ue_count=1,target="127.0.0.1")),
        dict(name="NGAP N2 Register",   badge="bngap",desc="gNB → AMF full procedure",
             data=dict(mode="scenario",protocol="NGAP",ue_count=1,target="127.0.0.1")),
    ],
    "Diameter / AAA": [
        dict(name="Diameter S6a",    badge="bdiam",  desc="MME → HSS AIR/ULR/PUR",
             data=dict(mode="scenario",protocol="DIAMETER",ue_count=1,target="127.0.0.1")),
        dict(name="Diameter Gx",     badge="bdiam",  desc="PCEF → PCRF CCR flow",
             data=dict(mode="scenario",protocol="GX",ue_count=1,target="127.0.0.1")),
        dict(name="RADIUS Auth",     badge="bradius",desc="Access-Request + Accounting",
             data=dict(mode="scenario",protocol="RADIUS",ue_count=1,target="127.0.0.1")),
        dict(name="RADIUS Load (20)",badge="bradius",desc="20 parallel AAA sessions",
             data=dict(mode="scenario",protocol="RADIUS",ue_count=20,target="127.0.0.1")),
    ],
    "Messaging / Directory": [
        dict(name="LDAP Bind + Search", badge="bldap", desc="Bind → subtree search → unbind",
             data=dict(mode="scenario",protocol="LDAP",ue_count=1,target="127.0.0.1")),
        dict(name="SMPP Submit SMS",    badge="bsmpp", desc="Bind → Submit SM × 3 → Unbind",
             data=dict(mode="scenario",protocol="SMPP",ue_count=1,target="127.0.0.1",submit_count=3)),
        dict(name="MQTT Device",        badge="bmqtt", desc="CONNECT → SUB → PUB × 5 → DISC",
             data=dict(mode="scenario",protocol="MQTT",ue_count=1,target="127.0.0.1",publish_count=5)),
        dict(name="MQTT IoT Fleet (50)",badge="bmqtt", desc="50 IoT devices publishing QoS-1",
             data=dict(mode="scenario",protocol="MQTT",ue_count=50,target="127.0.0.1",publish_count=3)),
    ],
    "TCP Stack": [
        dict(name="TCP Clean Flow",      badge="bgtp",desc="3-way HS + 64 KB data, no impairments",
             data=dict(mode="scenario",protocol="TCPSTACK",ue_count=1,target="127.0.0.1",
                       port=4000,payload_size=65536,loss_model="none",reorder=False,window_scale=0,mss=1460)),
        dict(name="TCP 2% Uniform Loss", badge="bgtp",desc="64 KB transfer, 2% random packet loss",
             data=dict(mode="scenario",protocol="TCPSTACK",ue_count=5,target="127.0.0.1",
                       port=4000,payload_size=65536,loss_model="uniform",loss_rate=0.02,reorder=False,window_scale=0,mss=1460)),
        dict(name="TCP Burst Loss",      badge="bgtp",desc="Gilbert-Elliott burst loss",
             data=dict(mode="scenario",protocol="TCPSTACK",ue_count=5,target="127.0.0.1",
                       port=4000,payload_size=65536,loss_model="burst",loss_rate=0.01,reorder=False,window_scale=0,mss=1460)),
        dict(name="TCP Reorder + Loss",  badge="bgtp",desc="Out-of-order + 1% loss, win-scale=7",
             data=dict(mode="scenario",protocol="TCPSTACK",ue_count=3,target="127.0.0.1",
                       port=4000,payload_size=131072,loss_model="uniform",loss_rate=0.01,reorder=True,window_scale=7,mss=1460)),
        dict(name="TCP Jumbo Frames",    badge="bgtp",desc="MSS=9000 (jumbo), 1 MB transfer",
             data=dict(mode="scenario",protocol="TCPSTACK",ue_count=1,target="127.0.0.1",
                       port=4000,payload_size=1048576,loss_model="none",reorder=False,window_scale=7,mss=9000)),
    ],
    "WebRTC / Media": [
        dict(name="WebRTC Voice Call",   badge="brtp",  desc="STUN→TURN→ICE→DTLS→RTP Opus 1s",
             data=dict(mode="scenario",protocol="WEBRTC",ue_count=1,target="127.0.0.1",
                       n_rtp_packets=50,payload_type=111,ptime_ms=20)),
        dict(name="WebRTC Video Call",   badge="brtp",  desc="STUN→TURN→ICE→DTLS→RTP H264 2s",
             data=dict(mode="scenario",protocol="WEBRTC",ue_count=1,target="127.0.0.1",
                       n_rtp_packets=60,payload_type=96,ptime_ms=33)),
        dict(name="WebRTC 5 Peers",      badge="brtp",  desc="5 concurrent WebRTC sessions",
             data=dict(mode="scenario",protocol="WEBRTC",ue_count=5,target="127.0.0.1",
                       n_rtp_packets=50,payload_type=111,ptime_ms=20)),
        dict(name="STUN Probe Only",     badge="brtp",  desc="STUN binding request/response",
             data=dict(mode="scenario",protocol="STUN",ue_count=1,target="127.0.0.1",
                       n_rtp_packets=0,payload_type=111,ptime_ms=20)),
    ],
    "Load / Stress": [
        dict(name="SIP INVITE Flood",  badge="battack",desc="High-rate SIP flood",
             data=dict(mode="attack",attack="sip_flood",count=200,target="127.0.0.1")),
        dict(name="GTP Session Flood", badge="battack",desc="Rapid GTP session flood",
             data=dict(mode="attack",attack="gtp_flood",count=200,target="127.0.0.1")),
        dict(name="UDP Flood",         badge="battack",desc="Generic UDP packet flood",
             data=dict(mode="scenario",protocol="UDP",count=500,port=9999,target="127.0.0.1")),
    ],
}

PROTO_PORTS = {
    "UDP":4000,"TCP":4000,"ICMP":0,"GTP":2123,"SIP":5060,"VOLTE":5060,"RTP":4000,
    "5G":38412,"NGAP":38412,"N2":38412,"PFCP":8805,"N4":8805,
    "DIAMETER":3868,"S6A":3868,"GX":3868,"RADIUS":1812,
    "LDAP":389,"SMPP":2775,"MQTT":1883,"TCPSTACK":4000,"REPLAY":0,
    "WEBRTC":3478,"STUN":3478,"TURN":3478,"ICE":3478,
}

def _badge(cls, text=None):
    t = text or BADGE.get(cls, cls)
    return f'<span class="proto-badge {cls}">{t}</span>'

def _terminal_html(limit=200) -> str:
    logs = get_logs()
    if not logs:
        return '<div class="terminal" style="color:#334155">Waiting for output…</div>'
    lines = []
    for e in logs[-limit:]:
        lvl = e["level"]
        lines.append(
            f'<span class="lts">{e["timestamp"]}</span> '
            f'<span class="l{lvl}">[{lvl:<7}]</span> '
            f'<span class="lcomp">[{e["component"]}]</span> '
            f'<span style="color:#94a3b8">{e["message"]}</span>'
        )
    return '<div class="terminal">' + "<br>".join(lines) + "</div>"

def _kpi_card(val, lbl, icon, kc, sub=""):
    sub_html = f'<div class="kpi-sub">{sub}</div>' if sub else ""
    return f"""<div class="kpi-card {kc}">
  <span class="kpi-icon">{icon}</span>
  <div class="kpi-val">{val}</div>
  <div class="kpi-lbl">{lbl}</div>
  {sub_html}
</div>"""

def _panel(title, dot_cls, badge="", content=""):
    badge_html = f'<span class="panel-badge">{badge}</span>' if badge else ""
    return f"""<div class="panel">
<div class="panel-header">
  <div class="panel-title"><div class="pt-dot {dot_cls}"></div>{title}</div>
  {badge_html}
</div>
{content}
</div>"""

# ══════════════════════════════════════════════════════════════════════════════
# SIDEBAR
# ══════════════════════════════════════════════════════════════════════════════
with st.sidebar:
    st.markdown(f"""
    <div class="sb-logo-strip">
      {_LOGO_DARK}
      <div class="tagline">AI Traffic Generator Platform</div>
    </div>""", unsafe_allow_html=True)

    # Status
    if st.session_state.running:
        sc,dc,st_txt = "sp-running","sd-running","RUNNING"
        detail = st.session_state.last_scenario[:36]
    elif st.session_state.run_error:
        sc,dc,st_txt = "sp-error","sd-error","ERROR"
        detail = st.session_state.run_error[:36]
    elif st.session_state.run_result is not None:
        sc,dc,st_txt = "sp-done","sd-done","COMPLETED"
        detail = st.session_state.last_scenario[:36]
    else:
        sc,dc,st_txt = "sp-idle","sd-idle","IDLE"
        detail = "Select a protocol and run"

    st.markdown(f"""<div class="status-pill {sc}">
      <div class="s-dot {dc}"></div>
      <span style="font-weight:700">{st_txt}</span>
      <span style="color:#94a3b8;font-weight:400"> — {detail}</span>
    </div>""", unsafe_allow_html=True)

    if st.session_state.run_error:
        st.error(st.session_state.run_error, icon="🚨")

    # Protocol
    st.markdown('<div class="sb-label">Protocol</div>', unsafe_allow_html=True)
    all_keys  = [p[0] for grp in PROTOCOLS.values() for p in grp]
    label_map = {p[0]: p[1] for grp in PROTOCOLS.values() for p in grp}
    selected_proto = st.selectbox(
        "Protocol", options=all_keys,
        format_func=lambda k: f"{k}  —  {label_map[k]}",
        key="sb_protocol", label_visibility="collapsed",
    )
    hint = PROTO_HINTS.get(selected_proto, "")
    if hint:
        st.markdown(f'<div class="hint-box">{hint}</div>', unsafe_allow_html=True)

    # Target
    st.markdown('<div class="sb-label">Target</div>', unsafe_allow_html=True)
    sb_target = st.text_input("IP", value="127.0.0.1", key="sb_target",
                               label_visibility="collapsed").strip()

    # Parameters
    st.markdown('<div class="sb-label">Parameters</div>', unsafe_allow_html=True)
    col_a, col_b = st.columns(2)
    sb_ue    = col_a.number_input("UE Count",  1, 5000, 1,  key="sb_ue")
    sb_count = col_b.number_input("Pkt Count", 1, 50000, 20, key="sb_count")

    default_port = PROTO_PORTS.get(selected_proto, 0)
    sb_extra = {}
    if selected_proto not in ("ICMP", "REPLAY"):
        sb_extra["port"] = st.number_input(
            f"Port  (default {default_port})", min_value=1, max_value=65535,
            value=default_port if default_port > 0 else 4000, key="sb_port",
        )

    if selected_proto == "RTP":
        sb_extra["codec"] = st.selectbox("Codec",["AMR-NB","AMR-WB","G711_PCMU","G729"],key="sb_codec")
    if selected_proto == "SMPP":
        sb_extra["submit_count"] = st.number_input("SMS per UE",1,100,3,key="sb_sms")
    if selected_proto == "MQTT":
        sb_extra["publish_count"] = st.number_input("Publish per UE",1,100,5,key="sb_pub")
        sb_extra["publish_qos"]   = st.selectbox("QoS",[0,1],index=1,key="sb_qos")
    if selected_proto == "LDAP":
        sb_extra["base_dn"] = st.text_input("Base DN","dc=example,dc=com",key="sb_dn")
    if selected_proto == "TCPSTACK":
        _tcp_pl_kb = st.number_input("Payload KB per UE",1,10240,64,key="sb_tcp_pl")
        sb_extra["payload_size"] = int(_tcp_pl_kb)*1024
        sb_extra["loss_model"]   = st.selectbox("Loss Model",["none","uniform","burst"],key="sb_tcp_lm")
        if sb_extra["loss_model"] != "none":
            sb_extra["loss_rate"] = st.slider("Loss Rate",0.0,1.0,0.02,step=0.01,key="sb_tcp_lr")
        else:
            sb_extra["loss_rate"] = 0.0
        sb_extra["reorder"]      = st.checkbox("Out-of-Order",value=False,key="sb_tcp_ro")
        sb_extra["window_scale"] = st.slider("Window Scale",0,14,0,key="sb_tcp_ws")
        sb_extra["mss"]          = st.number_input("MSS (bytes)",512,9000,1460,key="sb_tcp_mss")
    if selected_proto == "REPLAY":
        sb_pcap = st.file_uploader("PCAP file",type=["pcap","pcapng"],key="sb_pcap")
        sb_extra["pcap"] = "sample.pcap"
    else:
        sb_pcap = None

    # Timing
    with st.expander("⏱ Timing & Jitter", expanded=False):
        _tm = st.selectbox("Timing Model",["constant","gaussian","pareto","poisson","burst","onoff"],key="sb_tm")
        sb_extra["timing_model"] = _tm
        if _tm != "onoff":
            _mean = st.number_input("Mean IPD (ms)  [0=unlimited]",0.0,60000.0,0.0,step=1.0,key="sb_tm_mean")
            sb_extra["mean_ms"] = _mean
        else:
            _mean=0.0; sb_extra["mean_ms"]=0.0
        if _tm=="gaussian":   sb_extra["jitter_ms"]     = st.number_input("Jitter σ (ms)",0.0,500.0,5.0,key="sb_tm_jit")
        if _tm=="pareto":     sb_extra["pareto_shape"]  = st.slider("Pareto α",1.01,3.0,1.2,key="sb_tm_ps")
        if _tm=="burst":
            c1,c2=st.columns(2)
            sb_extra["burst_size"]   = c1.number_input("Burst pkts",1,1000,10,key="sb_tm_bsz")
            sb_extra["burst_gap_ms"] = c2.number_input("Gap ms",1.0,60000.0,100.0,key="sb_tm_bgp")
        if _tm=="onoff":
            c1,c2=st.columns(2)
            sb_extra["on_mean_ms"]  = c1.number_input("On ms",1.0,60000.0,500.0,key="sb_tm_on")
            sb_extra["off_mean_ms"] = c2.number_input("Off ms",1.0,60000.0,200.0,key="sb_tm_off")

    st.markdown("<br>", unsafe_allow_html=True)
    run_btn  = st.button("▶  Run Direct", use_container_width=True,
                          type="primary", disabled=st.session_state.running)
    stop_btn = st.button("↺  Reset",      use_container_width=True,
                          disabled=st.session_state.running)
    if stop_btn:
        clear_logs(); reset_metrics()
        st.session_state.run_error=None; st.session_state.run_result=None; st.rerun()

    if run_btn and not st.session_state.running:
        if sb_pcap:
            import tempfile
            ext = ".pcapng" if (sb_pcap.name or "").lower().endswith(".pcapng") else ".pcap"
            raw_bytes = sb_pcap.read()
            if not raw_bytes: st.error("Empty PCAP."); st.stop()
            tmp = tempfile.NamedTemporaryFile(delete=False, suffix=ext)
            tmp.write(raw_bytes); tmp.close(); sb_extra["pcap"] = tmp.name
        cfg = {"mode":"scenario","protocol":selected_proto,"target":sb_target,
               "ue_count":int(sb_ue),"count":int(sb_count),**sb_extra}
        st.session_state.last_scenario = f"{selected_proto} → {sb_target} × {sb_ue} UE"
        _launch(run_direct, cfg); st.rerun()

    with st.expander("🤖 AI Mode", expanded=False):
        st.caption("Requires Ollama or an API key.")
        sb_provider = st.selectbox("Provider",["ollama","chatgpt","claude"],key="sb_prov")
        sb_desc     = st.text_area("Describe scenario",value=f"{selected_proto} traffic to {sb_target}",height=68,key="sb_desc")
        ai_btn = st.button("▶  Run with AI",use_container_width=True,disabled=st.session_state.running,key="ai_btn")
        if ai_btn and not st.session_state.running:
            st.session_state.last_scenario=sb_desc[:50]; _launch(run,sb_desc,sb_provider); st.rerun()

    with st.expander("🔑 API Keys"):
        oai=st.text_input("OpenAI",type="password",value=os.getenv("OPENAI_API_KEY",""),key="oai_k")
        ant=st.text_input("Anthropic",type="password",value=os.getenv("ANTHROPIC_API_KEY",""),key="ant_k")
        if oai: os.environ["OPENAI_API_KEY"]=oai
        if ant: os.environ["ANTHROPIC_API_KEY"]=ant

# Auto-refresh
if st.session_state.running:
    time.sleep(0.4); st.rerun()

# ══════════════════════════════════════════════════════════════════════════════
# TOP NAV BAR
# ══════════════════════════════════════════════════════════════════════════════
m            = get_metrics()
err_count    = sum(1 for l in get_logs() if l["level"] == "ERROR")
sess_summary = session_mgr.summary()
hist         = m.get("history", [])
cur_pps      = hist[-1]["pps"] if hist else 0
peak_pps     = max((h["pps"] for h in hist), default=0)
total_pkts   = m["packets_sent"]

st.markdown(f"""
<div class="top-nav">
  <div class="nav-left">
    {_LOGO_DARK}
    <div>
      <div class="nav-title">AI Traffic Generator</div>
      <div class="nav-sub">5G · Telecom · Protocol Simulation Platform</div>
    </div>
    <div class="nav-pills">
      <div class="nav-pill active">Dashboard</div>
      <div class="nav-pill">Protocol: <strong>{selected_proto}</strong></div>
      <div class="nav-pill">Target: <strong>{sb_target}</strong></div>
    </div>
  </div>
  <div class="nav-right">
    <div class="nav-stat">
      <div class="nav-stat-val" style="color:#22c55e">{total_pkts:,}</div>
      <div class="nav-stat-lbl">Packets Sent</div>
    </div>
    <div class="nav-stat">
      <div class="nav-stat-val" style="color:#06b6d4">{cur_pps:,.0f}</div>
      <div class="nav-stat-lbl">Current PPS</div>
    </div>
    <div class="nav-stat">
      <div class="nav-stat-val" style="color:#{'ef4444' if err_count > 0 else 'f8fafc'}">{err_count}</div>
      <div class="nav-stat-lbl">Errors</div>
    </div>
  </div>
</div>
""", unsafe_allow_html=True)

# ── Tabs ───────────────────────────────────────────────────────────────────────
tab_dash, tab_term, tab_cap, tab_scen, tab_sess, tab_rpt, tab_cfg = st.tabs([
    "📊  Dashboard", "💻  Terminal", "🔬  Capture",
    "📋  Scenarios", "🗂  Sessions", "📈  Reports", "⚙️  Settings",
])

# ══════════════════════════════════════════════════════════════════════════════
# TAB — DASHBOARD
# ══════════════════════════════════════════════════════════════════════════════
with tab_dash:

    # ── Live UE progress bar (shown while running) ────────────────────────────
    if _prog.active or (_prog.total > 0 and st.session_state.running):
        pct_val = min(_prog.pct, 100.0) / 100.0
        ok_c  = f"✅ {_prog.ok}" if _prog.ok else "0"
        err_c = f"  ⚠ {_prog.err}" if _prog.err else ""
        eta   = f"  ETA {_prog.eta_s}s" if _prog.eta_s and _prog.eta_s != "0" else ""
        st.markdown(f"**{_prog.label}**  —  `{_prog.done}/{_prog.total} UEs`  {ok_c}{err_c}  **{_prog.rate}**{eta}")
        st.progress(pct_val)
        st.markdown("<br>", unsafe_allow_html=True)

    # ── KPI Cards (gradient coloured) ─────────────────────────────────────────
    kc1, kc2, kc3, kc4, kc5 = st.columns(5, gap="small")

    def _gkpi(col, val, lbl, icon, klass, sub=""):
        sub_html = f'<div class="kpi-sub">{sub}</div>' if sub else ""
        col.markdown(f"""<div class="kpi-card {klass}">
  <span class="kpi-icon">{icon}</span>
  <div class="kpi-val">{val}</div>
  <div class="kpi-lbl">{lbl}</div>
  {sub_html}
</div>""", unsafe_allow_html=True)

    _gkpi(kc1, f'{total_pkts:,}',        "Packets Sent",    "📦", "kc-blue",   f"Run #{st.session_state.run_count}")
    _gkpi(kc2, f'{cur_pps:,.0f}',         "Current PPS",     "⚡", "kc-green",  f"Peak {peak_pps:,.0f}")
    _gkpi(kc3, m["scenarios_run"],        "Scenarios Run",   "▶",  "kc-teal",   "All time")
    _gkpi(kc4, sess_summary["active"],    "Active Sessions", "🔗", "kc-orange", f"Total {sess_summary['total']}")
    _gkpi(kc5, err_count,                 "Errors",          "⚠",  "kc-red" if err_count > 0 else "kc-purple", "This session")

    st.markdown("<br>", unsafe_allow_html=True)

    # ── Quick Launch panel ────────────────────────────────────────────────────
    st.markdown("""<div class="panel">
<div class="panel-header">
  <div class="panel-title"><div class="pt-dot pt-blue"></div>Quick Launch</div>
  <span class="panel-badge">18 protocols ready</span>
</div>
<div class="ql-grid">
  <div class="ql-card ql-5g">
    <span class="ql-icon">📡</span>
    <div class="ql-name">5G / NR</div>
    <div class="ql-desc">NAS · GTP · NGAP · PFCP</div>
  </div>
  <div class="ql-card ql-volte">
    <span class="ql-icon">📞</span>
    <div class="ql-name">VoLTE / IMS</div>
    <div class="ql-desc">SIP · RTP · VoLTE</div>
  </div>
  <div class="ql-card ql-core">
    <span class="ql-icon">🌐</span>
    <div class="ql-name">Core Network</div>
    <div class="ql-desc">GTPv2-C · PFCP · NGAP</div>
  </div>
  <div class="ql-card ql-aaa">
    <span class="ql-icon">🔐</span>
    <div class="ql-name">AAA / Diameter</div>
    <div class="ql-desc">S6a · Gx · RADIUS</div>
  </div>
  <div class="ql-card ql-iot">
    <span class="ql-icon">🤖</span>
    <div class="ql-name">IoT / Messaging</div>
    <div class="ql-desc">MQTT · SMPP · LDAP</div>
  </div>
  <div class="ql-card ql-load">
    <span class="ql-icon">🔥</span>
    <div class="ql-name">Load & Stress</div>
    <div class="ql-desc">SIP Flood · GTP Flood</div>
  </div>
</div>
<div style="font-size:0.74rem;color:#94a3b8;padding:4px 0 0">
  Select a protocol in the sidebar and click <strong style="color:#2563eb">▶ Run Direct</strong> — or use the Scenarios tab for one-click launches.
</div>
</div>""", unsafe_allow_html=True)

    # ── Row: Traffic chart + Protocol Distribution ─────────────────────────────
    col_chart, col_donut = st.columns([6, 4], gap="medium")

    with col_chart:
        st.markdown("""<div class="panel">
<div class="panel-header">
  <div class="panel-title"><div class="pt-dot pt-blue"></div>Packet Rate Over Time</div>
  <span class="panel-badge">Live</span>
</div>""", unsafe_allow_html=True)
        if hist:
            try:
                import plotly.graph_objects as go
                fig = go.Figure()
                fig.add_trace(go.Scatter(
                    x=[h["ts"] for h in hist], y=[h["pps"] for h in hist],
                    mode="lines", name="PPS",
                    line=dict(color="#3b82f6", width=2.5, shape="spline"),
                    fill="tozeroy", fillcolor="rgba(59,130,246,0.10)",
                    hovertemplate="<b>%{y:,.0f} pps</b><extra></extra>",
                ))
                if peak_pps > 0:
                    fig.add_hline(y=peak_pps, line_dash="dot",
                                  line_color="rgba(34,197,94,0.45)", line_width=1.5,
                                  annotation_text=f"Peak {peak_pps:,.0f}",
                                  annotation_font_color="#16a34a", annotation_font_size=10)
                fig.update_layout(
                    plot_bgcolor="#ffffff", paper_bgcolor="#ffffff",
                    font=dict(color="#94a3b8", family="sans-serif", size=11),
                    xaxis=dict(showgrid=False, tickfont=dict(color="#cbd5e1"), showline=False),
                    yaxis=dict(showgrid=True, gridcolor="#f1f5f9",
                               title=dict(text="pps", font=dict(color="#94a3b8")),
                               tickfont=dict(color="#94a3b8")),
                    margin=dict(l=10, r=10, t=6, b=10), height=250, showlegend=False,
                )
                st.plotly_chart(fig, use_container_width=True)
            except ImportError:
                st.info("Install plotly: `pip install plotly`")
        else:
            # attractive empty state — shimmer bars
            st.markdown("""
<div style="padding:10px 0 8px">
  <div style="display:flex;align-items:flex-end;gap:6px;height:140px;margin-bottom:12px">
    <div style="flex:1;background:linear-gradient(180deg,#bfdbfe,#dbeafe);border-radius:4px 4px 0 0;height:35%"></div>
    <div style="flex:1;background:linear-gradient(180deg,#93c5fd,#bfdbfe);border-radius:4px 4px 0 0;height:55%"></div>
    <div style="flex:1;background:linear-gradient(180deg,#60a5fa,#93c5fd);border-radius:4px 4px 0 0;height:42%"></div>
    <div style="flex:1;background:linear-gradient(180deg,#3b82f6,#60a5fa);border-radius:4px 4px 0 0;height:75%"></div>
    <div style="flex:1;background:linear-gradient(180deg,#2563eb,#3b82f6);border-radius:4px 4px 0 0;height:90%"></div>
    <div style="flex:1;background:linear-gradient(180deg,#1d4ed8,#2563eb);border-radius:4px 4px 0 0;height:68%"></div>
    <div style="flex:1;background:linear-gradient(180deg,#1e40af,#1d4ed8);border-radius:4px 4px 0 0;height:82%"></div>
    <div style="flex:1;background:linear-gradient(180deg,#3b82f6,#60a5fa);border-radius:4px 4px 0 0;height:50%"></div>
    <div style="flex:1;background:linear-gradient(180deg,#60a5fa,#93c5fd);border-radius:4px 4px 0 0;height:38%"></div>
    <div style="flex:1;background:linear-gradient(180deg,#93c5fd,#bfdbfe);border-radius:4px 4px 0 0;height:60%"></div>
    <div style="flex:1;background:linear-gradient(180deg,#bfdbfe,#dbeafe);border-radius:4px 4px 0 0;height:44%"></div>
    <div style="flex:1;background:linear-gradient(180deg,#dbeafe,#eff6ff);border-radius:4px 4px 0 0;height:28%"></div>
  </div>
  <div style="text-align:center;color:#94a3b8;font-size:0.78rem">
    Run a scenario to see live packet rate data
  </div>
</div>""", unsafe_allow_html=True)
        st.markdown("</div>", unsafe_allow_html=True)

    with col_donut:
        st.markdown("""<div class="panel">
<div class="panel-header">
  <div class="panel-title"><div class="pt-dot pt-teal"></div>Protocol Distribution</div>
</div>""", unsafe_allow_html=True)
        try:
            from orchestrator.capture import get_captures
            pkts = get_captures(limit=500)
        except Exception:
            pkts = []

        if pkts:
            from collections import Counter
            _lbs = list(Counter(p["proto"] for p in pkts).keys())
            _vls = list(Counter(p["proto"] for p in pkts).values())
            _clrs = [PROTO_COLORS.get(l,"#94a3b8") for l in _lbs]
            try:
                import plotly.graph_objects as go
                fig2 = go.Figure(go.Pie(
                    labels=_lbs, values=_vls, hole=0.60,
                    marker=dict(colors=_clrs, line=dict(color="#fff",width=3)),
                    textinfo="percent", textfont=dict(size=11,color="#fff"),
                    hovertemplate="<b>%{label}</b><br>%{value} pkts (%{percent})<extra></extra>",
                ))
                fig2.update_layout(
                    plot_bgcolor="#fff", paper_bgcolor="#fff",
                    margin=dict(l=0,r=0,t=6,b=6), height=230,
                    legend=dict(font=dict(size=10,color="#64748b"),x=1.0,y=0.5,xanchor="left"),
                    annotations=[dict(text=f"<b>{sum(_vls):,}</b><br>pkts",
                                      x=0.5,y=0.5,font_size=13,font_color="#475569",showarrow=False)],
                )
                st.plotly_chart(fig2, use_container_width=True)
            except ImportError:
                for l,v in zip(_lbs[:6],_vls[:6]):
                    c=PROTO_COLORS.get(l,"#94a3b8"); pct=int(v/sum(_vls)*100)
                    st.markdown(f'<div class="proto-list-item"><div class="pli-left"><div class="pli-dot" style="background:{c}"></div><span class="pli-name">{l}</span></div><span class="pli-count">{v} ({pct}%)</span></div>', unsafe_allow_html=True)
        else:
            # attractive empty state — coloured donut placeholder
            st.markdown("""
<div style="display:flex;flex-direction:column;align-items:center;justify-content:center;padding:14px 0">
  <svg width="160" height="160" viewBox="0 0 160 160">
    <circle cx="80" cy="80" r="62" fill="none" stroke="#dbeafe" stroke-width="22"/>
    <circle cx="80" cy="80" r="62" fill="none" stroke="#3b82f6" stroke-width="22"
            stroke-dasharray="97 293" stroke-dashoffset="-20" stroke-linecap="round"/>
    <circle cx="80" cy="80" r="62" fill="none" stroke="#22c55e" stroke-width="22"
            stroke-dasharray="68 293" stroke-dashoffset="-117" stroke-linecap="round"/>
    <circle cx="80" cy="80" r="62" fill="none" stroke="#f97316" stroke-width="22"
            stroke-dasharray="52 293" stroke-dashoffset="-185" stroke-linecap="round"/>
    <circle cx="80" cy="80" r="62" fill="none" stroke="#a855f7" stroke-width="22"
            stroke-dasharray="38 293" stroke-dashoffset="-237" stroke-linecap="round"/>
    <text x="80" y="76" text-anchor="middle" font-size="15" font-weight="700" fill="#475569">Ready</text>
    <text x="80" y="93" text-anchor="middle" font-size="10" fill="#94a3b8">to capture</text>
  </svg>
  <div style="display:flex;gap:12px;flex-wrap:wrap;justify-content:center;margin-top:8px">
    <div style="display:flex;align-items:center;gap:5px"><div style="width:10px;height:10px;border-radius:2px;background:#3b82f6"></div><span style="font-size:0.7rem;color:#64748b">5G</span></div>
    <div style="display:flex;align-items:center;gap:5px"><div style="width:10px;height:10px;border-radius:2px;background:#22c55e"></div><span style="font-size:0.7rem;color:#64748b">VoLTE</span></div>
    <div style="display:flex;align-items:center;gap:5px"><div style="width:10px;height:10px;border-radius:2px;background:#f97316"></div><span style="font-size:0.7rem;color:#64748b">SIP</span></div>
    <div style="display:flex;align-items:center;gap:5px"><div style="width:10px;height:10px;border-radius:2px;background:#a855f7"></div><span style="font-size:0.7rem;color:#64748b">GTP</span></div>
  </div>
</div>""", unsafe_allow_html=True)
        st.markdown("</div>", unsafe_allow_html=True)

    # ── Row: Top Protocols bar + Session stats + Live log ─────────────────────
    st.markdown("<br>", unsafe_allow_html=True)
    col_bar, col_stats, col_log = st.columns([4, 2, 4], gap="medium")

    with col_bar:
        st.markdown("""<div class="panel">
<div class="panel-header">
  <div class="panel-title"><div class="pt-dot pt-purple"></div>Top Protocols</div>
</div>""", unsafe_allow_html=True)
        try:
            from orchestrator.capture import get_captures
            _pkts = get_captures(limit=500)
        except Exception:
            _pkts = []
        if _pkts:
            from collections import Counter
            pc = Counter(p["proto"] for p in _pkts).most_common(8)
            try:
                import plotly.graph_objects as go
                _lb=[x[0] for x in pc]; _vl=[x[1] for x in pc]
                _cl=[PROTO_COLORS.get(l,"#94a3b8") for l in _lb]
                fig4=go.Figure(go.Bar(
                    x=_vl, y=_lb, orientation="h",
                    marker=dict(color=_cl, line=dict(width=0)),
                    text=[f"{v:,}" for v in _vl], textposition="outside",
                    textfont=dict(size=11,color="#64748b"),
                    hovertemplate="<b>%{y}</b>: %{x:,} packets<extra></extra>",
                ))
                fig4.update_layout(
                    plot_bgcolor="#fff", paper_bgcolor="#fff",
                    font=dict(color="#94a3b8",size=11),
                    xaxis=dict(showgrid=True,gridcolor="#f1f5f9",tickfont=dict(color="#94a3b8")),
                    yaxis=dict(showgrid=False,tickfont=dict(color="#334155",size=12)),
                    margin=dict(l=10,r=50,t=4,b=8), height=260, showlegend=False, bargap=0.28,
                )
                st.plotly_chart(fig4, use_container_width=True)
            except ImportError:
                max_v=pc[0][1] if pc else 1
                for lbl,val in pc:
                    c=PROTO_COLORS.get(lbl,"#94a3b8"); pct=int(val/max_v*100)
                    st.markdown(f'<div class="proto-list-item"><div class="pli-left"><div class="pli-dot" style="background:{c}"></div><span class="pli-name">{lbl}</span></div><div class="mt-bar-wrap"><div class="mt-bar" style="width:{pct}%;background:{c}"></div></div><span class="pli-count">{val:,}</span></div>', unsafe_allow_html=True)
        else:
            # coloured placeholder bars
            st.markdown("""
<div style="padding:8px 0">
""" + "".join([
    f'<div style="display:flex;align-items:center;gap:10px;margin-bottom:10px">'
    f'<div style="width:52px;font-size:0.72rem;color:#94a3b8;text-align:right">{n}</div>'
    f'<div style="flex:1;height:18px;border-radius:4px;background:linear-gradient(90deg,{c},{c}88);opacity:0.35;width:{w}%"></div>'
    f'</div>'
    for n, c, w in [
        ("5G",      "#3b82f6", 88), ("VoLTE",   "#f97316", 72),
        ("SIP",     "#22c55e", 64), ("GTP",     "#a855f7", 55),
        ("RADIUS",  "#06b6d4", 42), ("MQTT",    "#16a34a", 33),
        ("DIAMETER","#ec4899", 25), ("PFCP",    "#eab308", 18),
    ]
]) + """
  <div style="text-align:center;color:#94a3b8;font-size:0.74rem;margin-top:10px">Run a scenario to populate</div>
</div>""", unsafe_allow_html=True)
        st.markdown("</div>", unsafe_allow_html=True)

    with col_stats:
        total_r = sess_summary["total"]
        closed  = sess_summary["closed"]
        ssr = int(closed / total_r * 100) if total_r > 0 else 100
        ssr_color = "#22c55e" if ssr >= 95 else ("#f97316" if ssr >= 80 else "#ef4444")
        st.markdown(f"""<div class="panel" style="height:100%">
<div class="panel-header">
  <div class="panel-title"><div class="pt-dot pt-green"></div>Session Health</div>
</div>
<div style="text-align:center;padding:8px 0 16px">
  <svg width="130" height="130" viewBox="0 0 130 130">
    <circle cx="65" cy="65" r="52" fill="none" stroke="#f1f5f9" stroke-width="16"/>
    <circle cx="65" cy="65" r="52" fill="none" stroke="{ssr_color}" stroke-width="16"
            stroke-dasharray="{int(ssr*3.267)} 326.7"
            stroke-dashoffset="81.7" stroke-linecap="round"/>
    <text x="65" y="60" text-anchor="middle" font-size="22" font-weight="800" fill="{ssr_color}">{ssr}%</text>
    <text x="65" y="76" text-anchor="middle" font-size="10" fill="#94a3b8">Success Rate</text>
  </svg>
</div>
<div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-top:4px">
  <div style="background:#f0fdf4;border-radius:8px;padding:10px;text-align:center">
    <div style="font-size:1.3rem;font-weight:800;color:#16a34a">{closed}</div>
    <div style="font-size:0.65rem;color:#86efac;text-transform:uppercase;letter-spacing:.08em">Closed</div>
  </div>
  <div style="background:#eff6ff;border-radius:8px;padding:10px;text-align:center">
    <div style="font-size:1.3rem;font-weight:800;color:#2563eb">{sess_summary['active']}</div>
    <div style="font-size:0.65rem;color:#93c5fd;text-transform:uppercase;letter-spacing:.08em">Active</div>
  </div>
  <div style="background:#{'fef2f2' if err_count>0 else 'f8fafc'};border-radius:8px;padding:10px;text-align:center">
    <div style="font-size:1.3rem;font-weight:800;color:#{'dc2626' if err_count>0 else '94a3b8'}">{err_count}</div>
    <div style="font-size:0.65rem;color:#{'fca5a5' if err_count>0 else 'cbd5e1'};text-transform:uppercase;letter-spacing:.08em">Errors</div>
  </div>
  <div style="background:#faf5ff;border-radius:8px;padding:10px;text-align:center">
    <div style="font-size:1.3rem;font-weight:800;color:#7c3aed">{m['scenarios_run']}</div>
    <div style="font-size:0.65rem;color:#c4b5fd;text-transform:uppercase;letter-spacing:.08em">Runs</div>
  </div>
</div>
</div>""", unsafe_allow_html=True)

    with col_log:
        lhdr, lclr = st.columns([4, 1])
        lhdr.markdown('<div class="panel-title" style="margin-bottom:8px"><div class="pt-dot pt-green"></div>Live Activity Log</div>', unsafe_allow_html=True)
        if lclr.button("Clear", key="dash_log_clr"):
            clear_logs(); st.rerun()
        st.markdown(_terminal_html(60), unsafe_allow_html=True)

    # ── Result panel ──────────────────────────────────────────────────────────
    if st.session_state.run_result:
        st.success("Scenario completed successfully")
        with st.expander("Show result JSON"):
            st.json(st.session_state.run_result)
    elif st.session_state.run_error:
        st.error(f"**Last run error:** {st.session_state.run_error}")

# ══════════════════════════════════════════════════════════════════════════════
# TAB — TERMINAL
# ══════════════════════════════════════════════════════════════════════════════
with tab_term:
    h1, h2 = st.columns([6, 1])
    h1.markdown('<div class="panel-title" style="margin-bottom:10px"><div class="pt-dot pt-blue"></div>Full Log Output</div>', unsafe_allow_html=True)
    if h2.button("🗑 Clear", key="term_clear"):
        clear_logs(); st.rerun()
    st.markdown(_terminal_html(300), unsafe_allow_html=True)
    logs_now = get_logs()
    if logs_now:
        st.download_button("⬇ Download logs",
            data="\n".join(f"[{l['timestamp']}] [{l['level']}] [{l['component']}] {l['message']}" for l in logs_now),
            file_name="traffic_gen.log", mime="text/plain")

# ══════════════════════════════════════════════════════════════════════════════
# TAB — CAPTURE
# ══════════════════════════════════════════════════════════════════════════════
with tab_cap:
    from orchestrator.capture import get_captures, get_sessions, clear as clear_captures
    import pandas as pd
    ch1, ch2 = st.columns([6, 1])
    ch1.markdown('<div class="panel-title" style="margin-bottom:10px"><div class="pt-dot pt-teal"></div>Packet Capture Inspector</div>', unsafe_allow_html=True)
    if ch2.button("🗑 Clear", key="cap_clear"): clear_captures(); st.rerun()

    packets = get_captures(limit=2000)
    if not packets:
        st.info("No packets captured yet. Run any scenario — packets appear here in real time.")
    else:
        # ── Session Summary Bar ───────────────────────────────────────────────
        sessions = get_sessions()
        tagged   = [s for s in sessions if s["session_id"] is not None]
        if tagged:
            _PROTO_CLR = {"5G-NAS":"#3b82f6","HTTP":"#16a34a","HTTPS":"#16a34a",
                          "SIP":"#f97316","DNS":"#8b5cf6","GTP":"#7c3aed",
                          "RTP":"#ef4444","TLS":"#0ea5e9","DIAMETER":"#d97706",
                          "DEFAULT":"#64748b"}
            def _clr(p): return _PROTO_CLR.get(p.upper(), _PROTO_CLR["DEFAULT"])

            chips_html = ""
            for s in tagged:
                sid_short = (s["session_id"] or "")[:8]
                uid       = s["ue_id"] or sid_short
                protos    = " → ".join(s["protos"][:5]) + (" …" if len(s["protos"]) > 5 else "")
                first_clr = _clr(s["protos"][0]) if s["protos"] else "#64748b"
                chips_html += (
                    f'<span style="display:inline-block;margin:2px 4px;padding:3px 9px;'
                    f'border-radius:12px;background:{first_clr}22;border:1px solid {first_clr}55;'
                    f'font-size:0.72rem;color:#e2e8f0;">'
                    f'<b style="color:{first_clr}">{uid}</b>'
                    f'<span style="color:#64748b;margin:0 4px">·</span>'
                    f'{protos}'
                    f'<span style="color:#475569;margin-left:6px">{s["count"]} pkts</span>'
                    f'</span>'
                )
            st.markdown(
                f'<div style="background:#1e293b;border:1px solid #334155;border-radius:8px;'
                f'padding:8px 12px;margin-bottom:10px">'
                f'<span style="font-size:0.72rem;color:#64748b;margin-right:8px">'
                f'{len(tagged)} session{"s" if len(tagged)!=1 else ""}</span>'
                f'{chips_html}</div>',
                unsafe_allow_html=True
            )

        # ── Filters ───────────────────────────────────────────────────────────
        f1, f2, f3, f4 = st.columns([2, 2, 2, 1])
        proto_opts   = ["ALL"] + sorted({p["proto"] for p in packets})
        session_opts = ["ALL"] + [
            (s["session_id"] or "untagged")
            for s in sessions if s["session_id"] is not None
        ]
        filt_proto   = f1.selectbox("Protocol",       proto_opts,   key="cap_fproto")
        filt_sess    = f2.selectbox("Session",         session_opts, key="cap_fsess")
        filt_dst     = f3.text_input("Dst IP contains", "",          key="cap_fdst").strip()
        filt_min     = f4.number_input("Min B", 0, 65535, 0,        key="cap_fmin")

        filtered = [
            p for p in packets
            if (filt_proto == "ALL" or p["proto"] == filt_proto)
            and (filt_sess  == "ALL" or (p.get("session_id") or "untagged") == filt_sess)
            and (not filt_dst or filt_dst in (p["dst"] or ""))
            and p["size"] >= filt_min
        ]
        st.caption(f"Showing {len(filtered)} / {len(packets)} packets")

        # ── Packet Table ──────────────────────────────────────────────────────
        _DIR_ARROW = {"TX": "↑", "RX": "↓", "": "·"}
        rows = []
        for p in filtered:
            sid = p.get("session_id") or ""
            rows.append({
                "#":       p["seq"],
                "Time":    p["ts"],
                "Dir":     _DIR_ARROW.get(p.get("direction",""), "·"),
                "Proto":   p["proto"],
                "UE":      (p.get("ue_id") or "")[:16],
                "Session": sid[:8] if sid else "—",
                "Dst":     p["dst"],
                "Port":    p["port"],
                "Size":    p["size"],
            })
        df = pd.DataFrame(rows)
        sel = st.dataframe(df, use_container_width=True, hide_index=True,
                           on_select="rerun", selection_mode="single-row")
        selected_rows = sel.selection.rows if hasattr(sel, "selection") else []

        # ── Selected Packet Detail ────────────────────────────────────────────
        if selected_rows:
            pkt = filtered[selected_rows[0]]
            sid = pkt.get("session_id") or ""
            uid = pkt.get("ue_id") or ""
            st.markdown(
                f"**Packet #{pkt['seq']}**  —  "
                f"`{pkt['proto']}` → `{pkt['dst']}:{pkt['port']}` ({pkt['size']} B)"
                + (f"  ·  session `{sid[:8]}`" if sid else "")
                + (f"  ·  UE `{uid}`"          if uid else "")
            )
            chx, cfd = st.columns([3, 2], gap="large")
            with chx:
                st.markdown("##### Hex Dump")
                raw = bytes.fromhex(pkt["hex"]) if pkt["hex"] else b""
                lines = []
                for i in range(0, len(raw), 16):
                    chunk = raw[i:i+16]
                    lines.append(
                        f"{i:04x}  {' '.join(f'{b:02x}' for b in chunk):<47}  "
                        f"{''.join(chr(b) if 32<=b<127 else '.' for b in chunk)}"
                    )
                st.code("\n".join(lines) or "(empty)", language=None)
            with cfd:
                st.markdown("##### Decoded Fields")
                fields = pkt.get("fields") or {}
                if fields:
                    st.json(fields)
                else:
                    decoded = _auto_decode(pkt["proto"], raw)
                    if decoded: st.json(decoded)
                    else: st.caption("No decoded fields available.")

            # ── Session Timeline (shown when a session packet is selected) ────
            if sid:
                sess_pkts = [p for p in packets if p.get("session_id") == sid]
                if len(sess_pkts) > 1:
                    st.markdown(f"##### Session Timeline  —  `{sid[:8]}`  ({len(sess_pkts)} packets)")
                    tl_rows = []
                    for sp in sess_pkts:
                        msg = sp["fields"].get("msg_type") or sp["fields"].get("direction","") or sp["proto"]
                        tl_rows.append({
                            "#":     sp["seq"],
                            "Time":  sp["ts"],
                            "Dir":   _DIR_ARROW.get(sp.get("direction",""), "·"),
                            "Proto": sp["proto"],
                            "Message": str(msg)[:60],
                            "Size":  sp["size"],
                        })
                    st.dataframe(pd.DataFrame(tl_rows), use_container_width=True,
                                 hide_index=True)

        import json as _json
        st.download_button("⬇ Export JSON", data=_json.dumps(filtered, indent=2),
                           file_name="captures.json", mime="application/json",
                           key="cap_dl")


def _auto_decode(proto: str, raw: bytes) -> dict:
    import struct
    try:
        if proto in ("GTP","GTPv2") and len(raw)>=8:
            return {"version_flags":f"0x{raw[0]:02x}","message_type":raw[1],
                    "length":struct.unpack_from(">H",raw,2)[0],"teid":f"0x{struct.unpack_from('>I',raw,4)[0]:08x}"}
        if proto=="SIP" and raw:
            return {"first_line":raw.split(b"\r\n")[0].decode("utf-8",errors="replace")}
        if proto=="MQTT" and len(raw)>=2:
            ptype=(raw[0]>>4)&0x0F
            pnames={1:"CONNECT",2:"CONNACK",3:"PUBLISH",4:"PUBACK",8:"SUBSCRIBE",
                    9:"SUBACK",12:"PINGREQ",13:"PINGRESP",14:"DISCONNECT"}
            return {"packet_type":pnames.get(ptype,f"TYPE_{ptype}"),"flags":f"0x{raw[0]&0x0F:x}","remaining":raw[1]}
        if proto=="SMPP" and len(raw)>=16:
            cmd_len,cmd_id,cmd_status,seq=struct.unpack_from(">IIII",raw)
            cnames={1:"bind_receiver",2:"bind_transmitter",9:"bind_transceiver",4:"submit_sm",
                    5:"deliver_sm",6:"unbind",0x15:"enquire_link",
                    0x80000009:"bind_transceiver_resp",0x80000004:"submit_sm_resp",
                    0x80000006:"unbind_resp",0x80000015:"enquire_link_resp"}
            return {"command":cnames.get(cmd_id,f"0x{cmd_id:08x}"),"status":cmd_status,"sequence":seq,"length":cmd_len}
        if proto=="DIAMETER" and len(raw)>=20:
            return {"version":raw[0],"length":struct.unpack_from(">I",bytes([0])+raw[1:4])[0],
                    "flags":f"0x{raw[4]:02x}","command_code":struct.unpack_from(">I",bytes([0])+raw[5:8])[0],
                    "app_id":struct.unpack_from(">I",raw,8)[0]}
        if proto=="RADIUS" and len(raw)>=4:
            codes={1:"Access-Request",2:"Access-Accept",3:"Access-Reject",4:"Accounting-Request",5:"Accounting-Response"}
            return {"code":codes.get(raw[0],str(raw[0])),"id":raw[1],"length":struct.unpack_from(">H",raw,2)[0]}
        if proto=="PFCP" and len(raw)>=4:
            mts={1:"Heartbeat Req",2:"Heartbeat Resp",5:"Association Setup Req",6:"Association Setup Resp",
                 50:"Session Establishment Req",51:"Session Establishment Resp",
                 52:"Session Modification Req",54:"Session Deletion Req"}
            return {"version":(raw[0]>>5)&0x07,"message_type":mts.get(raw[1],str(raw[1])),
                    "length":struct.unpack_from(">H",raw,2)[0]}
        if proto=="LDAP" and len(raw)>=2:
            return {"tag":f"0x{raw[0]:02x}","length":raw[1],"raw_preview":raw[:32].hex()}
    except Exception: pass
    return {}

# ══════════════════════════════════════════════════════════════════════════════
# TAB — SCENARIOS
# ══════════════════════════════════════════════════════════════════════════════
with tab_scen:
    st.markdown('<div class="panel-title" style="margin-bottom:4px"><div class="pt-dot pt-purple"></div>Scenario Library</div>', unsafe_allow_html=True)
    st.caption("One-click direct execution — no AI or server required.")
    st.markdown("")
    for category, items in SCENARIOS.items():
        with st.expander(f"**{category}**  ({len(items)})", expanded=True):
            cols = st.columns(2, gap="medium")
            for idx, sc in enumerate(items):
                with cols[idx % 2]:
                    bc = sc["badge"]; btxt = BADGE.get(bc,"")
                    st.markdown(f"""<div class="sc-card">
                      <span class="proto-badge {bc}">{btxt}</span>
                      <div class="sc-title">{sc['name']}</div>
                      <div class="sc-desc">{sc['desc']}</div>
                    </div>""", unsafe_allow_html=True)
                    if st.button("▶ Run", key=f"sc_{category}_{idx}",
                                  use_container_width=True, disabled=st.session_state.running):
                        st.session_state.last_scenario = sc["name"]
                        _launch(run_direct, sc["data"]); st.rerun()

# ══════════════════════════════════════════════════════════════════════════════
# TAB — SESSIONS
# ══════════════════════════════════════════════════════════════════════════════
with tab_sess:
    import pandas as pd
    s = session_mgr.summary()
    sa, sb_, sc_ = st.columns(3)
    sa.metric("Active",  s["active"])
    sb_.metric("Closed", s["closed"])
    sc_.metric("Total",  s["total"])
    st.markdown("---")
    r1, r2 = st.columns(2, gap="large")
    with r1:
        st.markdown('<div class="panel-title" style="margin-bottom:8px"><div class="pt-dot pt-blue"></div>Active Sessions</div>', unsafe_allow_html=True)
        active = session_mgr.get_all_sessions()
        if active: st.dataframe(pd.DataFrame(list(active.values())), use_container_width=True, hide_index=True)
        else: st.info("No active sessions.")
    with r2:
        st.markdown('<div class="panel-title" style="margin-bottom:8px"><div class="pt-dot pt-orange"></div>Session History</div>', unsafe_allow_html=True)
        sess_hist = session_mgr.get_history()
        if sess_hist: st.dataframe(pd.DataFrame(sess_hist), use_container_width=True, hide_index=True)
        else: st.info("No closed sessions yet.")
    st.markdown("---")
    st.markdown('<div class="panel-title" style="margin-bottom:8px"><div class="pt-dot pt-teal"></div>Persistent Run History (SQLite)</div>', unsafe_allow_html=True)
    try:
        from db.database import get_runs as db_get_runs, get_run_stats, delete_run
        stats = get_run_stats()
        ds1, ds2, ds3, ds4 = st.columns(4)
        ds1.metric("Total Runs",    stats.get("total") or 0)
        ds2.metric("Total Packets", f'{int(stats.get("total_packets") or 0):,}')
        ds3.metric("Peak PPS",      f'{stats.get("max_pps") or 0:.0f}')
        ds4.metric("Failures",      stats.get("failures") or 0)
        db_runs = db_get_runs(limit=100)
        if db_runs:
            df_db = pd.DataFrame([{
                "ID":r["id"],"Protocol":r["protocol"],"Target":r["target"],
                "Mode":r["mode"],"Status":r["status"],"Packets":r["packets_sent"],
                "PeakPPS":r["peak_pps"],"Duration":f'{r["duration_sec"]:.1f}s',
                "Started":r["started_at"],"Ended":r["ended_at"],
            } for r in db_runs])
            st.dataframe(df_db, use_container_width=True, hide_index=True)
            with st.expander("Delete a run"):
                del_id = st.number_input("Run ID",min_value=1,step=1,key="del_run_id")
                if st.button("Delete",key="del_run_btn"):
                    delete_run(int(del_id)); st.success(f"Run {del_id} deleted."); st.rerun()
        else: st.info("No runs in database yet.")
    except Exception as e: st.warning(f"DB unavailable: {e}")

# ══════════════════════════════════════════════════════════════════════════════
# TAB — REPORTS
# ══════════════════════════════════════════════════════════════════════════════
with tab_rpt:
    st.markdown('<div class="panel-title" style="margin-bottom:4px"><div class="pt-dot pt-green"></div>Load Test Reports</div>', unsafe_allow_html=True)
    st.caption("Current session KPIs + full persistent history from SQLite.")
    try:
        from orchestrator.report import get_runs, generate_report, clear as clear_report
        from orchestrator.kpi import kpi as kpi_col
        import pandas as pd
        runs = get_runs()
        rc1, rc2, rc3, rc4 = st.columns([3, 2, 1, 1])
        rpt_name = rc1.text_input("Report name","Load Test",key="rpt_name")
        rpt_dir  = rc2.text_input("Output folder","reports",key="rpt_dir")
        gen_btn  = rc3.button("Generate",use_container_width=True,key="rpt_gen")
        clr_btn  = rc4.button("Clear",use_container_width=True,key="rpt_clr")
        if clr_btn: clear_report(); st.rerun()
        if gen_btn:
            try:
                from orchestrator.report import set_test_name
                set_test_name(rpt_name)
                html_p, json_p = generate_report(rpt_dir)
                dl1, dl2 = st.columns(2)
                dl1.download_button("⬇ HTML Report",html_p.read_bytes(),html_p.name,"text/html",key="dl_html")
                dl2.download_button("⬇ JSON Report",json_p.read_bytes(),json_p.name,"application/json",key="dl_json")
                st.success(f"Saved to {rpt_dir}/")
            except Exception as _rpt_err:
                st.error(f"Report generation failed: {_rpt_err}")
        if runs:
            rows = []
            for r in runs:
                ks = r.get("kpi_stats", {})
                rk = next((k for k in ks if "rtt" in k), None)
                # Use None (→ NaN) instead of "—" so all numeric columns stay
                # float64 — Arrow cannot serialise mixed float/string columns.
                rtt_avg   = ks[rk]["avg"] if rk else None
                rtt_p95   = ks[rk]["p95"] if rk else None
                tot_avg   = ks.get("total_ms", {}).get("avg")  # None if absent
                rows.append({
                    "Protocol":    r["protocol"],
                    "Target":      r["target"],
                    "UEs":         r["ue_count"],
                    "OK":          r["ok"],
                    "Err":         r["errors"],
                    "SSR %":       r["ssr_pct"],
                    "RTT avg ms":  rtt_avg,
                    "RTT p95 ms":  rtt_p95,
                    "Total avg ms":tot_avg,
                    "Time":        r["timestamp"],
                })
            df = pd.DataFrame(rows)
            # Ensure float columns are float64 (NaN for missing) so Arrow is happy
            for _col in ("RTT avg ms", "RTT p95 ms", "Total avg ms"):
                if _col in df.columns:
                    df[_col] = pd.to_numeric(df[_col], errors="coerce")
            st.dataframe(df, use_container_width=True, hide_index=True)
        else: st.info("No runs yet. Run a scenario from the sidebar or Scenarios tab.")

        st.markdown("---")
        st.markdown('<div class="panel-title" style="margin-bottom:8px"><div class="pt-dot pt-orange"></div>Voice KPIs  —  3GPP TS 22.101 §25</div>', unsafe_allow_html=True)
        kpis = kpi_col.get_kpis()
        if kpis.get("calls_attempted",0) > 0:
            kv1, kv2, kv3, kv4 = st.columns(4)
            kv1.metric("MOS avg",    kpis.get("mos_avg") or "—",    help="Target ≥ 3.5")
            kv2.metric("CST P95 ms", kpis.get("cst_p95_ms") or "—", help="Target < 2000 ms")
            kv3.metric("Drop %",     f"{kpis.get('drop_rate_pct',0):.2f}%", help="Target < 2%")
            kv4.metric("SSR %",      f"{kpis.get('ssr_pct',0):.1f}%",       help="Target ≥ 99%")
            status = kpis.get("kpi_status","N/A")
            clr = {"PASS":"#16a34a","WARN":"#d97706","FAIL":"#dc2626"}.get(status,"#64748b")
            st.markdown(f"**Overall:** <span style='color:{clr};font-weight:700'>{status}</span>", unsafe_allow_html=True)
        else: st.info("No voice/VoLTE KPI data yet.")

        st.markdown("---")
        st.markdown('<div class="panel-title" style="margin-bottom:8px"><div class="pt-dot pt-purple"></div>Real vs Generated Traffic Comparator</div>', unsafe_allow_html=True)
        st.caption("Compare a PCAP file against real-world traffic baselines to score realism.")

        _cmp_col1, _cmp_col2 = st.columns([2, 1])
        with _cmp_col1:
            _pcap_upload = st.file_uploader(
                "Upload a PCAP file  (or check the box below to use the current recording)",
                type=["pcap", "pcapng"], key="cmp_pcap_upload")
        with _cmp_col2:
            _baseline_names = ["auto", "voip_g711", "voip_opus", "web_browse",
                                "video_stream", "file_transfer", "iot_sensor",
                                "dns_only", "tls_handshake", "quic_stream", "game_fps"]
            _ref_sel = st.selectbox("Reference baseline", _baseline_names, key="cmp_ref",
                                    help="auto = pick the closest match automatically")

        _use_cur_chk = st.checkbox("Use current PCAP recording", key="cmp_use_current", value=True)
        _run_cmp_btn = st.button("Run Comparison", key="cmp_run")

        if _run_cmp_btn:
            import tempfile as _tmpmod, os as _os2
            _cmp_pcap_path = None
            try:
                from orchestrator.pcap_writer import pcap_path as _pcap_path_fn
                _cur_pcap = _pcap_path_fn()
            except Exception:
                _cur_pcap = None

            if _pcap_upload is not None:
                _tmp = _tmpmod.NamedTemporaryFile(delete=False, suffix=".pcap")
                _tmp.write(_pcap_upload.read())
                _tmp.close()
                _cmp_pcap_path = _tmp.name
            elif _use_cur_chk and _cur_pcap and _os2.path.exists(_cur_pcap):
                _cmp_pcap_path = _cur_pcap

            if not _cmp_pcap_path:
                st.warning("No PCAP available. Upload a file or start/stop a PCAP recording first (Inspector tab).")
            else:
                with st.spinner("Parsing PCAP and computing statistics…"):
                    try:
                        from engines.validation.stats_compare import StatsCompare
                        _sc_obj  = StatsCompare()
                        _cmp_rpt = _sc_obj.compare(_cmp_pcap_path, reference=_ref_sel)

                        # ── Summary header ────────────────────────────────────
                        _gs        = _cmp_rpt.generated_stats
                        _flat_pct  = int(_cmp_rpt.overall_score  * 100)
                        _wtd_pct   = int(_cmp_rpt.weighted_score * 100)
                        _verdict   = "PASS" if _cmp_rpt.overall_pass else "FAIL"
                        _vcol      = "#16a34a" if _cmp_rpt.overall_pass else "#dc2626"

                        _hdr1, _hdr2, _hdr3, _hdr4, _hdr5 = st.columns(5)
                        _hdr1.metric("Verdict",         _verdict)
                        _hdr2.metric("Flat Score",      f"{_flat_pct}%")
                        _hdr3.metric("Weighted Score",  f"{_wtd_pct}%",
                                     help="Weighted by traffic-type dimension importance")
                        _hdr4.metric("Reference",       _cmp_rpt.reference_name)
                        _hdr5.metric("Closest Match",   _cmp_rpt.closest_match)

                        # ── Traffic overview ──────────────────────────────────
                        _ov = st.columns(6)
                        _ov[0].metric("Packets",      f"{_gs.total_packets:,}")
                        _ov[1].metric("Total Bytes",  f"{_gs.total_bytes:,}")
                        _ov[2].metric("Duration",     f"{_gs.duration_s:.1f}s")
                        _ov[3].metric("Flows",        f"{_gs.total_flows:,}")
                        _ov[4].metric("Hurst H",      f"{_gs.hurst_exponent:.3f}",
                                      help="0.5=Poisson  0.7–0.9=bursty/realistic")
                        _ov[5].metric("Bimodality BC",f"{_gs.bimodality_coeff:.3f}",
                                      help=">0.555 = bimodal pkt size distribution")

                        _ov2 = st.columns(5)
                        _ov2[0].metric("Pkt Size Mean", f"{_gs.pkt_size_mean:.0f} B")
                        _ov2[1].metric("Pkt Size P50",  f"{_gs.pkt_size_p50:.0f} B")
                        _ov2[2].metric("Pkt Size P95",  f"{_gs.pkt_size_p95:.0f} B")
                        _ov2[3].metric("IAT mean",      f"{_gs.iat_mean_ms:.1f} ms")
                        _ov2[4].metric("IAT CoV",       f"{_gs.iat_cov:.2f}",
                                       help="<0.5=regular  ~1=Poisson  >2=bursty")

                        # ── Dimension Scores (5 bars) ─────────────────────────
                        if _cmp_rpt.dimension_scores:
                            st.markdown("**Dimension Scores**")
                            _dim_colors = {
                                "EXCELLENT": "#16a34a",
                                "GOOD":      "#2563eb",
                                "WARN":      "#d97706",
                                "FAIL":      "#dc2626",
                            }
                            for _dim in _cmp_rpt.dimension_scores:
                                _dc  = _dim_colors.get(_dim.verdict, "#64748b")
                                _pct = int(_dim.score)
                                _bar = int(_dim.score / 100 * 20)
                                _bar_filled = "█" * _bar + "░" * (20 - _bar)
                                st.markdown(
                                    f"<div style='display:flex;align-items:center;gap:10px;"
                                    f"margin:3px 0;font-size:0.82rem'>"
                                    f"<span style='width:75px;font-weight:600;color:#475569'>"
                                    f"{_dim.label}</span>"
                                    f"<span style='color:{_dc};font-family:monospace'>"
                                    f"{_bar_filled}</span>"
                                    f"<span style='color:{_dc};font-weight:700;width:45px'>"
                                    f"{_pct}/100</span>"
                                    f"<span style='color:#94a3b8;font-size:0.75rem'>"
                                    f"wt={_dim.weight:.0%}  {_dim.detail[:50]}</span>"
                                    f"</div>",
                                    unsafe_allow_html=True)

                        # ── Anomaly fingerprints ──────────────────────────────
                        if _cmp_rpt.anomalies:
                            st.markdown("**Anomaly Fingerprints**")
                            _sev_style = {
                                "critical": ("🔴", "#7f1d1d", "#fef2f2", "#fca5a5"),
                                "warning":  ("🟠", "#78350f", "#fffbeb", "#fde68a"),
                                "info":     ("🔵", "#1e3a5f", "#eff6ff", "#93c5fd"),
                            }
                            for _an in _cmp_rpt.anomalies:
                                _icon, _tc, _bg, _bc = _sev_style.get(
                                    _an.severity, ("⚪","#64748b","#f8fafc","#e2e8f0"))
                                st.markdown(
                                    f"<div style='background:{_bg};border:1px solid {_bc};"
                                    f"border-radius:6px;padding:7px 11px;margin:4px 0;"
                                    f"font-size:0.80rem'>"
                                    f"<b style='color:{_tc}'>{_icon} [{_an.severity.upper()}]"
                                    f" {_an.metric}</b>  "
                                    f"<span style='color:{_tc}'>{_an.message}</span><br>"
                                    f"<span style='color:#64748b;font-size:0.74rem'>"
                                    f"Got: <b>{_an.generated_val}</b>  "
                                    f"Expected: <b>{_an.expected_val}</b></span>"
                                    f"</div>",
                                    unsafe_allow_html=True)

                        # ── Per-metric comparison table ───────────────────────
                        with st.expander("Per-metric detail table", expanded=False):
                            _cmp_rows = []
                            for _mc in _cmp_rpt.comparisons:
                                _cmp_rows.append({
                                    "Metric":    _mc.name,
                                    "Generated": round(_mc.generated, 3),
                                    "Reference": round(_mc.reference, 3),
                                    "Z-Score":   round(_mc.z_score,   2),
                                    "KS Stat":   round(_mc.ks_stat,   4),
                                    "Status":    "PASS" if _mc.passed else "FAIL",
                                    "Detail":    _mc.detail,
                                })
                            if _cmp_rows:
                                _df_cmp = pd.DataFrame(_cmp_rows)
                                for _nc in ("Generated", "Reference", "Z-Score", "KS Stat"):
                                    _df_cmp[_nc] = pd.to_numeric(_df_cmp[_nc], errors="coerce")

                                def _highlight_status(s):
                                    return [
                                        ("background-color:#166534;color:#bbf7d0"
                                         if v == "PASS"
                                         else "background-color:#7f1d1d;color:#fecaca")
                                        for v in s
                                    ]

                                st.dataframe(
                                    _df_cmp.style.apply(_highlight_status, subset=["Status"]),
                                    use_container_width=True,
                                    hide_index=True,
                                )

                        # ── Download ──────────────────────────────────────────
                        import json as _json2
                        st.download_button(
                            "⬇ Download Comparison JSON",
                            data=_json2.dumps(_cmp_rpt.to_dict(), indent=2).encode(),
                            file_name="traffic_comparison.json",
                            mime="application/json",
                            key="cmp_dl_json",
                        )
                    except Exception as _cmp_err:
                        st.error(f"Comparison failed: {_cmp_err}")

        st.markdown("---")
        st.markdown('<div class="panel-title" style="margin-bottom:8px"><div class="pt-dot pt-teal"></div>Persistent Run History</div>', unsafe_allow_html=True)
        try:
            from db.database import get_runs as db_get_runs
            db_runs = db_get_runs(limit=50)
            if db_runs:
                st.dataframe(pd.DataFrame([{
                    "ID":r["id"],"Protocol":r["protocol"],"Target":r["target"],
                    "Status":r["status"],"Packets":r["packets_sent"],"Errors":r["errors"],
                    "PeakPPS":r["peak_pps"],"Duration":f'{r["duration_sec"]:.1f}s',"Started":r["started_at"],
                } for r in db_runs]), use_container_width=True, hide_index=True)
            else: st.info("No DB history yet.")
        except Exception as e: st.warning(f"DB unavailable: {e}")
    except Exception as e: st.warning(f"Report tab error: {e}")

# ══════════════════════════════════════════════════════════════════════════════
# TAB — SETTINGS
# ══════════════════════════════════════════════════════════════════════════════
with tab_cfg:
    st.markdown('<div class="panel-title" style="margin-bottom:16px"><div class="pt-dot pt-blue"></div>Settings</div>', unsafe_allow_html=True)

    c_l, c_r, c_api = st.columns(3, gap="large")

    with c_l:
        st.markdown("""<div class="panel">
<div class="panel-header"><div class="panel-title"><div class="pt-dot pt-purple"></div>Ollama (Local LLM)</div></div>""", unsafe_allow_html=True)
        ou  = st.text_input("Server URL",  value=os.getenv("OLLAMA_URL",   "http://localhost:11434"), key="cfg_ou")
        om  = st.text_input("Model name",  value=os.getenv("OLLAMA_MODEL", "mistral"),               key="cfg_om")
        os.environ["OLLAMA_URL"]   = ou
        os.environ["OLLAMA_MODEL"] = om
        st.caption("Start Ollama: `ollama serve`  then  `ollama pull mistral`")
        st.markdown("</div>", unsafe_allow_html=True)

    with c_r:
        st.markdown("""<div class="panel">
<div class="panel-header"><div class="panel-title"><div class="pt-dot pt-green"></div>OpenAI / ChatGPT</div></div>""", unsafe_allow_html=True)
        ok   = st.text_input("API Key",    type="password", value=os.getenv("OPENAI_API_KEY",""),    key="cfg_ok")
        omod = st.text_input("Model",      value=os.getenv("OPENAI_MODEL","gpt-4o-mini"),             key="cfg_om2")
        if ok: os.environ["OPENAI_API_KEY"] = ok
        os.environ["OPENAI_MODEL"] = omod
        st.markdown("</div>", unsafe_allow_html=True)

    with c_api:
        st.markdown("""<div class="panel">
<div class="panel-header"><div class="panel-title"><div class="pt-dot pt-teal"></div>Claude / Anthropic</div></div>""", unsafe_allow_html=True)
        ak   = st.text_input("API Key",    type="password", value=os.getenv("ANTHROPIC_API_KEY",""), key="cfg_ak")
        amod = st.text_input("Model",      value=os.getenv("CLAUDE_MODEL","claude-opus-4-6"),         key="cfg_am")
        if ak: os.environ["ANTHROPIC_API_KEY"] = ak
        os.environ["CLAUDE_MODEL"] = amod
        st.markdown("</div>", unsafe_allow_html=True)
