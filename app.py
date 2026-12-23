"""Mini SIEM - SOC-style dashboard.

Mini SIEM: Security Log Analysis and Detection Validation
Author: Amal Tlili | 2MPSSR | 2026/2027

Run with:  streamlit run app.py
Requires:  streamlit, pandas, plotly   (optional: geoip2 for the attack map)

Data sources
  Historical : data/ssh_honey_csv/ssh_attacks_full.csv + data/alerts.csv
  Live       : data/live_alerts.jsonl  (written by live_detector.py)
               data/live_syslog.log    (written by live_receiver.py; only used for freshness)
"""

import html
import json
import re
import time
from collections import Counter
from datetime import datetime
from pathlib import Path

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from ai_assistant import analyze_alert, ask_siem_question

st.set_page_config(
    page_title="Mini SIEM | Amal Tlili",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)

# --------------------------------------------------
# CONFIG
# --------------------------------------------------

DATASET_PATH = Path("data/ssh_honey_csv/ssh_attacks_full.csv")
ALERTS_PATH = Path("data/alerts.csv")
LIVE_ALERTS_PATH = Path("data/live_alerts.jsonl")
LIVE_LOG_PATH = Path("data/live_syslog.log")

# Optional geolocation sources (checked in this order, after lat/lon columns):
GEO_CSV_PATH = Path("data/ip_geo.csv")
GEOIP_DB_PATH = Path("data/GeoLite2-City.mmdb")

# Where the honeypot sits on the map (arcs end here). Edit to your real location.
HONEYPOT = {"name": "Honeypot", "lat": 50.11, "lon": 8.68}

PROJECT_TITLE = "Mini SIEM: Security Log Analysis and Detection Validation"
AUTHOR = "Amal Tlili"
CLASS_YEAR = "2MPSSR"
ACADEMIC_YEAR = "2026/2027"

LIVE_STALE_MINUTES = 15      # live log older than this is shown as "Idle"
AUTO_REFRESH_SECONDS = 15    # optional auto-refresh interval (off by default)

REQUIRED_EVENT_COLS = {"timestamp", "ip", "session_id", "event_type"}
REQUIRED_ALERT_COLS = {"rule_id", "rule_name", "source_ip", "timestamp", "severity"}

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
SEV_COLORS = {
    "CRITICAL": "#ef4444",
    "HIGH": "#f97316",
    "MEDIUM": "#eab308",
    "LOW": "#3b82f6",
    "INFO": "#94a3b8",
}
OBSERVED_COLOR = "#38bdf8"

# Navigation icons: Streamlit's built-in Material Symbols (monochrome, professional).
NAV = {
    "Dashboard": ":material/dashboard:",
    "Alerts": ":material/notifications:",
    "Investigation": ":material/manage_search:",
    "Detection Rules": ":material/rule:",
}

# Material icon used in the red HIGH-severity banners (replaces the siren emoji).
WARN_ICON = ":material/warning:"

RULE_CATALOG = {
    "SSH-DET-001": {
        "title": "Repeated SSH Login Events",
        "purpose": "Identify repeated SSH login events from the same IP.",
        "condition": "At least 10 events within 10 minutes.",
        "mitre": "T1110 - Brute Force",
        "severity": "HIGH",
        "type": "Historical",
    },
    "SSH-DET-002": {
        "title": "Suspicious Command Execution",
        "purpose": "Identify suspicious download-and-execute behavior.",
        "condition": "Network activity + temp file usage + chmod +x + execution.",
        "mitre": "T1105 - Ingress Tool Transfer / T1059 - Command Execution",
        "severity": "HIGH",
        "type": "Historical",
    },
    "LIVE-SSH-001": {
        "title": "Repeated Failed SSH Logins",
        "purpose": "Detect repeated failed SSH authentication attempts from one source IP.",
        "condition": "At least 5 failed SSH login attempts within 5 minutes.",
        "mitre": "T1110 - Brute Force",
        "severity": "HIGH",
        "type": "Live",
    },
}

# --------------------------------------------------
# THEME
# --------------------------------------------------

st.markdown(
    """
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@500;700&display=swap');

:root {
  --bg:#050914; --card:#0b1426; --card2:#101c33;
  --line:rgba(56,189,248,.16); --line-strong:rgba(56,189,248,.40);
  --text:#e8f0fb; --muted:#8aa0bd;
  --accent:#22d3ee; --accent2:#6366f1; --danger:#ef4444;
  --mono:'JetBrains Mono','Cascadia Code',Consolas,'Courier New',monospace;
  --sans:'Inter','Segoe UI',system-ui,-apple-system,sans-serif;
}

/* ---------- canvas: dark navy + faint cyber grid + neon glows ---------- */
.stApp {
  background:
    radial-gradient(900px 420px at 12% -8%, rgba(34,211,238,.10), transparent 60%),
    radial-gradient(800px 420px at 100% 0%, rgba(99,102,241,.13), transparent 60%),
    linear-gradient(rgba(56,189,248,.035) 1px, transparent 1px),
    linear-gradient(90deg, rgba(56,189,248,.035) 1px, transparent 1px),
    var(--bg);
  background-size:auto, auto, 40px 40px, 40px 40px, auto;
  background-attachment:fixed;
  color:var(--text);
}
.stApp, .stApp p, .stApp label, .stApp h1, .stApp h2, .stApp h3, .stApp h4,
.stApp button, .stApp input, .stApp td, .stApp th, .stApp li { font-family:var(--sans); }

header[data-testid="stHeader"], footer, #MainMenu, [data-testid="stSidebar"],
[data-testid="stSidebarCollapsedControl"], [data-testid="collapsedControl"] { display:none !important; }
.block-container { padding-top:1.0rem; padding-bottom:70px; max-width:1600px; }
h1,h2,h3,h4 { color:var(--text) !important; letter-spacing:.2px; }
h3 { text-shadow:0 0 22px rgba(34,211,238,.18); }
p, label, span { color:inherit; }
[data-testid="stCaptionContainer"] { color:var(--muted); }

/* ---------- scrollbars ---------- */
*::-webkit-scrollbar { width:9px; height:9px; }
*::-webkit-scrollbar-track { background:transparent; }
*::-webkit-scrollbar-thumb { background:rgba(56,189,248,.25); border-radius:8px; }
*::-webkit-scrollbar-thumb:hover { background:rgba(56,189,248,.55); }

/* ---------- header bar ---------- */
div[data-testid="stHorizontalBlock"]:has(.brand) {
  padding-bottom:12px; margin-bottom:4px; border-bottom:1px solid;
  border-image:linear-gradient(90deg, transparent, rgba(34,211,238,.55), rgba(99,102,241,.45), transparent) 1;
}

/* nav (st.radio rendered as a top bar) */
div[data-testid="stRadio"] [role="radiogroup"] {
  gap:4px; flex-wrap:nowrap; width:fit-content; padding:4px;
  background:rgba(9,17,33,.75); border:1px solid var(--line); border-radius:13px;
  box-shadow:0 4px 24px -10px rgba(0,0,0,.6);
}
div[data-testid="stRadio"] label { padding:8px 15px; border-radius:10px; cursor:pointer; color:var(--muted); transition:.18s; }
div[data-testid="stRadio"] label:hover { color:var(--text); background:rgba(34,211,238,.07); }
div[data-testid="stRadio"] label:has(input:checked) {
  background:linear-gradient(180deg, rgba(34,211,238,.16), rgba(99,102,241,.14)); color:#fff;
  box-shadow: inset 0 -2px 0 var(--accent), 0 0 20px -8px var(--accent);
}
/* hide the round radio indicator (older and newer Streamlit/BaseWeb markup) */
div[data-testid="stRadio"] label > div:first-child:not([data-testid]),
div[data-testid="stRadio"] label[data-baseweb="radio"] > span:first-child { display:none !important; }
div[data-testid="stRadio"] label p { font-size:.92rem; font-weight:500; display:flex; align-items:center; gap:7px; }
div[data-testid="stRadio"] label span[data-testid="stIconMaterial"] { font-size:1.15rem; color:inherit; }

/* brand + profile */
.brand { display:flex; align-items:center; gap:10px; font-weight:800; letter-spacing:1px; font-size:1.15rem; cursor:pointer; }
.brand > div:last-child {
  background:linear-gradient(90deg,#ffffff,#67e8f9 70%); -webkit-background-clip:text; background-clip:text;
  -webkit-text-fill-color:transparent;
}
.brand small { display:block; font-weight:500; font-size:.62rem; color:var(--muted); letter-spacing:1.5px;
  -webkit-text-fill-color:var(--muted); }
.brand-logo { width:36px; height:36px; border-radius:10px; display:grid; place-items:center; color:#fff;
  background:linear-gradient(135deg,#0ea5e9,#6366f1 60%,#7c3aed);
  border:1px solid rgba(165,243,252,.45); box-shadow:0 0 22px -2px rgba(34,211,238,.65); }
.brand-logo svg { width:20px; height:20px; display:block; }

/* Clickable logo: the real Streamlit button (key="logo_about") is stretched over the brand block and made
   fully transparent. The container is taken out of the layout flow, so no stray box appears under the logo. */
div[data-testid="stColumn"]:has(.brand), div[data-testid="column"]:has(.brand) { position:relative; }
div[data-testid="stColumn"]:has(.brand) [data-testid="stVerticalBlock"],
div[data-testid="column"]:has(.brand) [data-testid="stVerticalBlock"] { gap:0; }
.st-key-logo_about,
div[data-testid="stColumn"]:has(.brand) div[data-testid="stElementContainer"]:has(.stButton),
div[data-testid="stColumn"]:has(.brand) .stElementContainer:has(.stButton),
div[data-testid="column"]:has(.brand) .element-container:has(.stButton) {
  position:absolute !important; inset:0 !important; width:100% !important; height:100% !important;
  margin:0 !important; padding:0 !important; z-index:5; opacity:0; }
.st-key-logo_about .stButton, .st-key-logo_about [data-testid="stButton"],
.st-key-logo_about [data-testid="stTooltipHoverTarget"],
.st-key-logo_about button {
  width:100% !important; height:100% !important; min-height:0 !important; padding:0 !important; cursor:pointer; }

.profile { display:flex; align-items:center; justify-content:flex-end; gap:14px; }
.bell { position:relative; display:flex; align-items:center; color:#cfe3f7; }
.bell svg { width:21px; height:21px; display:block; }
.bell b { position:absolute; top:-9px; right:-10px; background:var(--danger); color:#fff; font-size:.62rem;
  padding:1px 5px; border-radius:999px; box-shadow:0 0 12px rgba(239,68,68,.8); animation:pulseRed 2.2s infinite; }
.avatar { width:36px; height:36px; border-radius:50%; display:grid; place-items:center; font-weight:700;
  background:linear-gradient(135deg,#12274a,#1d2d4a); border:1px solid rgba(34,211,238,.55);
  box-shadow:0 0 16px -3px rgba(34,211,238,.55); }
.who { line-height:1.15; font-size:.85rem; font-weight:600; }
.who small { display:block; color:var(--muted); font-weight:400; font-size:.7rem; }

/* filters popover button */
[data-testid="stPopover"] button, button[data-testid="stPopoverButton"] {
  background:rgba(9,17,33,.75) !important; border:1px solid var(--line) !important; border-radius:10px !important;
  color:var(--text) !important; transition:.18s; }
[data-testid="stPopover"] button:hover, button[data-testid="stPopoverButton"]:hover {
  border-color:var(--line-strong) !important; box-shadow:0 0 18px -6px var(--accent); }

/* ---------- cards ---------- */
.card, div[data-testid="stVerticalBlockBorderWrapper"] {
  background:linear-gradient(180deg, rgba(16,28,51,.88), rgba(9,17,33,.92));
  border:1px solid var(--line) !important; border-radius:16px;
  box-shadow:0 10px 34px -14px rgba(0,0,0,.75), inset 0 1px 0 rgba(255,255,255,.04);
  transition:border-color .2s, box-shadow .2s;
}
.card:hover, div[data-testid="stVerticalBlockBorderWrapper"]:hover {
  border-color:var(--line-strong) !important;
  box-shadow:0 10px 34px -14px rgba(0,0,0,.75), 0 0 28px -12px rgba(34,211,238,.55), inset 0 1px 0 rgba(255,255,255,.05);
}
.card { padding:16px 18px; height:100%; }
div[data-testid="stVerticalBlockBorderWrapper"] { padding:6px 8px; }
.card-head { display:flex; justify-content:space-between; align-items:center; margin-bottom:12px; }
.card-title { font-weight:600; font-size:.98rem; color:var(--text); letter-spacing:.3px; }
.card-title::before { content:""; display:inline-block; width:3px; height:14px; border-radius:2px; margin-right:9px;
  vertical-align:-2px; background:linear-gradient(180deg,var(--accent),var(--accent2)); box-shadow:0 0 10px var(--accent); }
.card-sub { color:var(--muted); font-size:.75rem; }

/* KPI cards (fixed height + no text wrapping so all four cards are identical) */
.kpi { position:relative; overflow:hidden; display:flex; align-items:center; gap:14px; justify-content:space-between;
  box-sizing:border-box; height:112px;
  background:linear-gradient(180deg, rgba(16,28,51,.92), rgba(9,17,33,.95)); border:1px solid var(--line);
  border-radius:16px; padding:0 18px; transition:.2s;
  box-shadow:0 10px 34px -14px rgba(0,0,0,.75), inset 0 1px 0 rgba(255,255,255,.04); }
.kpi::before { content:""; position:absolute; left:0; top:0; bottom:0; width:3px;
  background:linear-gradient(180deg,var(--accent),var(--accent2)); box-shadow:0 0 14px var(--accent); }
.kpi:hover { transform:translateY(-2px); border-color:var(--line-strong);
  box-shadow:0 14px 34px -14px rgba(0,0,0,.8), 0 0 30px -10px rgba(34,211,238,.6); }
.kpi-left { display:flex; gap:14px; align-items:center; min-width:0; }
.kpi-left > div:last-child { min-width:0; }
.kpi-spark { flex:none; line-height:0; }
.kpi-icon { flex:none; width:44px; height:44px; border-radius:12px; display:grid; place-items:center;
  border:1px solid rgba(255,255,255,.12); box-shadow:0 0 20px -6px currentColor; }
.kpi-icon svg { width:22px; height:22px; display:block; }
.kpi-label { color:var(--muted); font-size:.74rem; text-transform:uppercase; letter-spacing:.8px; white-space:nowrap; }
.kpi-value { font-family:var(--mono); font-size:1.9rem; font-weight:700; line-height:1.15;
  text-shadow:0 0 22px rgba(34,211,238,.35); white-space:nowrap; }
.kpi-delta { font-size:.72rem; margin-top:2px; white-space:nowrap; }
.good { color:#34d399; } .bad { color:#fb923c; } .flat { color:var(--muted); }

/* legend, status, lists */
.legend-row { display:flex; align-items:center; gap:10px; padding:7px 0; font-size:.86rem; border-bottom:1px solid rgba(56,189,248,.08); }
.legend-row:last-child { border-bottom:none; }
.dot { width:9px; height:9px; border-radius:50%; display:inline-block; flex:none; box-shadow:0 0 8px rgba(125,211,252,.55); }
.legend-row .name { flex:1; color:#cbd5e1; }
.legend-row .val { color:var(--text); font-family:var(--mono); font-size:.8rem; font-variant-numeric:tabular-nums; }
.status-row { display:flex; justify-content:space-between; align-items:center; padding:9px 0;
  border-bottom:1px solid rgba(56,189,248,.08); font-size:.88rem; gap:10px; }
.status-row:last-child { border-bottom:none; }
.status-row .st { display:flex; align-items:center; gap:7px; font-size:.8rem; text-align:right; font-family:var(--mono); color:#cfe3f7; }
.tbl { width:100%; border-collapse:collapse; font-size:.85rem; }
.tbl th { text-align:left; color:var(--muted); font-weight:600; font-size:.7rem; text-transform:uppercase; letter-spacing:1px;
  padding:6px 8px; border-bottom:1px solid var(--line); }
.tbl td { padding:9px 8px; border-bottom:1px solid rgba(56,189,248,.08); color:#dbe9f8; }
.tbl tr:hover td { background:rgba(34,211,238,.05); }
.tbl tr:last-child td { border-bottom:none; }
.case { display:flex; justify-content:space-between; align-items:center; padding:10px 0; border-bottom:1px solid rgba(56,189,248,.08); gap:10px; }
.case:last-child { border-bottom:none; }
.case .t { font-size:.88rem; } .case .id { color:var(--muted); font-size:.74rem; font-family:var(--mono); }
.pill { font-size:.72rem; padding:2px 10px; border-radius:999px; font-weight:600; background:rgba(99,102,241,.14);
  border:1px solid rgba(99,102,241,.25); }
.pill-live { background:rgba(127,29,29,.45); color:#fecaca; border:1px solid rgba(239,68,68,.7);
  box-shadow:0 0 12px -2px rgba(239,68,68,.7); animation:pulseRed 2.2s infinite; letter-spacing:.8px; }
.pill-hist { background:rgba(22,35,59,.8); color:var(--muted); border:1px solid var(--line); }
.ago { color:var(--muted); font-size:.74rem; min-width:46px; text-align:right; }

/* ---------- alerts (HIGH warnings get a red neon glow) ---------- */
div[data-testid="stAlert"] { border-radius:12px; }
div[data-testid="stAlert"]:has([data-testid="stAlertContentError"]) {
  border:1px solid rgba(239,68,68,.55); border-left:4px solid var(--danger);
  background:linear-gradient(90deg, rgba(239,68,68,.20), rgba(127,29,29,.08)) !important;
  box-shadow:0 0 22px -8px rgba(239,68,68,.75); animation:glowRed 2.8s ease-in-out infinite;
}
div[data-testid="stAlert"]:has([data-testid="stAlertContentError"]) > div { background:transparent !important; }
div[data-testid="stAlert"]:has([data-testid="stAlertContentInfo"]) {
  border:1px solid rgba(56,189,248,.35); background:linear-gradient(90deg, rgba(14,165,233,.12), rgba(99,102,241,.06)) !important; }
div[data-testid="stAlert"]:has([data-testid="stAlertContentInfo"]) > div { background:transparent !important; }

/* ---------- inputs, tabs, expanders, tables, code ---------- */
div[data-baseweb="select"] > div, div[data-baseweb="input"] > div, .stTextInput input, .stDateInput input {
  background:rgba(7,13,27,.9) !important; border-color:var(--line) !important; border-radius:10px !important; }
div[data-baseweb="select"] > div:focus-within, div[data-baseweb="input"] > div:focus-within {
  border-color:var(--accent) !important; box-shadow:0 0 0 1px var(--accent), 0 0 18px -6px var(--accent) !important; }
span[data-baseweb="tag"] { background:rgba(34,211,238,.14) !important; color:#a5f3fc !important;
  border:1px solid rgba(34,211,238,.35); border-radius:8px !important; }

button[data-baseweb="tab"] { color:var(--muted); transition:.15s; }
button[data-baseweb="tab"][aria-selected="true"] { color:#fff; text-shadow:0 0 14px rgba(34,211,238,.6); }
div[data-baseweb="tab-highlight"] { background:var(--accent) !important; box-shadow:0 0 12px var(--accent); }
div[data-baseweb="tab-border"] { background:var(--line) !important; }

[data-testid="stExpander"] details { border:1px solid var(--line) !important; border-radius:12px !important;
  background:rgba(10,18,34,.65); transition:border-color .2s; }
[data-testid="stExpander"] details:hover { border-color:var(--line-strong) !important; }

[data-testid="stDataFrame"] { border:1px solid var(--line); border-radius:12px; overflow:hidden;
  box-shadow:0 8px 28px -14px rgba(0,0,0,.7); }

div[data-testid="stCode"] pre, pre { background:#060d1b !important; border:1px solid var(--line); border-radius:10px;
  font-family:var(--mono) !important; }

/* About dialog */
div[data-testid="stDialog"] div[role="dialog"] {
  background:linear-gradient(180deg,#0e1a31,#080f20) !important; border:1px solid var(--line-strong);
  border-radius:18px; box-shadow:0 0 70px -12px rgba(34,211,238,.4); }

/* ticker */
.ticker { position:fixed; left:0; right:0; bottom:0; z-index:50; background:rgba(5,9,20,.92); backdrop-filter:blur(8px);
  border-top:1px solid rgba(34,211,238,.28); box-shadow:0 -8px 28px rgba(34,211,238,.07);
  padding:10px 28px; display:flex; gap:28px; font-size:.8rem; color:#b6c3d8; overflow:hidden; white-space:nowrap; }
.ticker b { color:var(--text); font-family:var(--mono); font-weight:600; }
.ticker .tag { color:var(--accent); font-weight:700; margin-right:7px; letter-spacing:1.2px; font-size:.72rem;
  text-shadow:0 0 10px rgba(34,211,238,.6); }

/* buttons */
.stButton > button, .stButton > div > button { background:transparent; color:var(--accent); border:none; padding:0; font-size:.82rem; transition:.15s; }
.stButton > button:hover, .stButton > div > button:hover { color:#a5f3fc; background:transparent; border:none; text-shadow:0 0 12px rgba(34,211,238,.7); }
.stDownloadButton > button { background:linear-gradient(135deg,#0ea5e9,#6366f1); color:#fff; border:none; border-radius:10px;
  box-shadow:0 0 22px -8px #38bdf8; transition:.18s; }
.stDownloadButton > button:hover { filter:brightness(1.12); box-shadow:0 0 28px -6px #38bdf8; color:#fff; }

[data-testid="stMetric"] { background:linear-gradient(180deg, rgba(16,28,51,.88), rgba(9,17,33,.92));
  border:1px solid var(--line); border-left:3px solid var(--accent); padding:14px; border-radius:12px; }
[data-testid="stMetricValue"] { color:#38bdf8; font-family:var(--mono); text-shadow:0 0 18px rgba(34,211,238,.35); }
[data-testid="stMetricLabel"] { color:var(--muted); }

hr { border:none !important; height:1px; background:linear-gradient(90deg, transparent, var(--line-strong), transparent); }

/* ---------- animations ---------- */
@keyframes pulseRed { 0%,100% { box-shadow:0 0 10px -2px rgba(239,68,68,.6); } 50% { box-shadow:0 0 20px 0 rgba(239,68,68,.95); } }
@keyframes glowRed { 0%,100% { box-shadow:0 0 14px -8px rgba(239,68,68,.6); } 50% { box-shadow:0 0 28px -6px rgba(239,68,68,.9); } }
@media (prefers-reduced-motion: reduce) { * { animation:none !important; transition:none !important; } }
</style>
""",
    unsafe_allow_html=True,
)

# --------------------------------------------------
# HELPERS
# --------------------------------------------------


def H(s: str) -> str:
    """Collapse HTML to one line so Markdown never treats indentation as code."""
    return "".join(line.strip() for line in s.splitlines())


def esc(x) -> str:
    return html.escape(str(x))


# Professional line icons (24x24 stroke icons, Lucide-style) used instead of emojis.
_ICON_PATHS = {
    "shield-check": '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m9 12 2 2 4-4"/>',
    "shield-alert": '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="M12 8v4"/><path d="M12 16h.01"/>',
    "network": '<rect x="16" y="16" width="6" height="6" rx="1"/><rect x="2" y="16" width="6" height="6" rx="1"/><rect x="9" y="2" width="6" height="6" rx="1"/><path d="M5 16v-3a1 1 0 0 1 1-1h12a1 1 0 0 1 1 1v3"/><path d="M12 12V8"/>',
    "layers": '<path d="M12.83 2.18a2 2 0 0 0-1.66 0L2.6 6.08a1 1 0 0 0 0 1.83l8.58 3.91a2 2 0 0 0 1.66 0l8.58-3.9a1 1 0 0 0 0-1.83z"/><path d="m22 17.65-9.17 4.16a2 2 0 0 1-1.66 0L2 17.65"/><path d="m22 12.65-9.17 4.16a2 2 0 0 1-1.66 0L2 12.65"/>',
    "activity": '<path d="M22 12h-2.48a2 2 0 0 0-1.93 1.46l-2.35 8.36a.25.25 0 0 1-.48 0L9.24 2.18a.25.25 0 0 0-.48 0l-2.35 8.36A2 2 0 0 1 4.49 12H2"/>',
    "bell": '<path d="M10.268 21a2 2 0 0 0 3.464 0"/><path d="M3.262 15.326A1 1 0 0 0 4 17h16a1 1 0 0 0 .74-1.673C19.41 13.956 18 12.499 18 8A6 6 0 0 0 6 8c0 4.499-1.411 5.956-2.738 7.326"/>',
}


def icon(name: str, size: int = 20) -> str:
    """Inline SVG icon that inherits the surrounding text colour."""
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{size}" height="{size}" viewBox="0 0 24 24" '
            f'fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" '
            f'stroke-linejoin="round" aria-hidden="true">{_ICON_PATHS[name]}</svg>')


def show_df(df, **kwargs):
    try:
        st.dataframe(df, width="stretch", hide_index=True, **kwargs)
    except TypeError:
        st.dataframe(df, use_container_width=True, hide_index=True, **kwargs)


def show_chart(fig, height=300):
    fig.update_layout(
        template="plotly_dark", paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
        margin=dict(l=8, r=8, t=8, b=8), height=height,
    )
    try:
        st.plotly_chart(fig, width="stretch", config={"displayModeBar": False})
    except TypeError:
        st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})


def style_severity(df):
    if "severity" not in df.columns:
        return df

    def _c(v):
        c = SEV_COLORS.get(str(v).upper())
        return f"background-color:{c}; color:#0b1120; font-weight:700" if c else ""

    styler = df.style
    apply_cells = getattr(styler, "map", None) or styler.applymap  # pandas >= 2.1 / older
    return apply_cells(_c, subset=["severity"])


def first_existing(df, candidates):
    return next((c for c in candidates if c in df.columns), None)


def goto(page_name: str):
    st.session_state["page"] = page_name


def go_live():
    """Jump to the Alerts page pre-filtered on live alerts."""
    st.session_state["page"] = "Alerts"
    st.session_state["alert_source"] = "Live"


def rel_time(ts, ref) -> str:
    if pd.isna(ts) or pd.isna(ref):
        return "n/a"
    s = max((ref - ts).total_seconds(), 0)
    if s < 3600:
        return f"{int(s // 60)}m ago"
    if s < 86400:
        return f"{int(s // 3600)}h ago"
    return f"{int(s // 86400)}d ago"


def spark_series(df, tcol, start, end, n=24, uniq=None):
    df = df.dropna(subset=[tcol])
    if df.empty or end <= start:
        return [0] * n
    pos = ((df[tcol] - start) / (end - start) * n).clip(0, n - 1).astype(int)
    g = df.assign(_b=pos).groupby("_b")
    s = g[uniq].nunique() if uniq else g.size()
    return s.reindex(range(n), fill_value=0).tolist()


def period_delta(df, tcol, start, end, uniq=None):
    """% change between first and second half of the selected range."""
    df = df.dropna(subset=[tcol])
    if df.empty or end <= start:
        return None
    mid = start + (end - start) / 2
    a, b = df[df[tcol] < mid], df[df[tcol] >= mid]
    fa = a[uniq].nunique() if uniq else len(a)
    fb = b[uniq].nunique() if uniq else len(b)
    return None if fa == 0 else (fb - fa) / fa * 100


def sparkline(values, color, w=96, h=44):
    if len(values) < 2 or max(values) == min(values):
        values = [0, 0] if len(values) < 2 else [v + (i % 2) * 0.01 for i, v in enumerate(values)]
    lo, hi = min(values), max(values)
    span = (hi - lo) or 1
    pts = [(i / (len(values) - 1) * w, h - 4 - (v - lo) / span * (h - 8)) for i, v in enumerate(values)]
    line = " ".join(f"{x:.1f},{y:.1f}" for x, y in pts)
    area = f"0,{h} {line} {w},{h}"
    return (
        f'<svg width="{w}" height="{h}" viewBox="0 0 {w} {h}">'
        f'<polygon points="{area}" fill="{color}" opacity="0.14"/>'
        f'<polyline points="{line}" fill="none" stroke="{color}" stroke-width="2" '
        f'stroke-linejoin="round" stroke-linecap="round"/></svg>'
    )


def kpi_card(label, value, icon_name, color, series, delta, good_when=None):
    if delta is None:
        d_html, cls = "no prior period", "flat"
    else:
        arrow = "▲" if delta >= 0 else "▼"
        if good_when is None or abs(delta) < 0.5:
            cls = "flat"
        else:
            cls = "good" if (delta < 0) == (good_when == "down") else "bad"
        d_html = f"{arrow} {abs(delta):.0f}% vs prev. period"
    return H(f"""
    <div class="kpi">
      <div class="kpi-left">
        <div class="kpi-icon" style="background:{color}22;color:{color}">{icon(icon_name, 22)}</div>
        <div>
          <div class="kpi-label">{esc(label)}</div>
          <div class="kpi-value">{value}</div>
          <div class="kpi-delta {cls}">{d_html}</div>
        </div>
      </div>
      <div class="kpi-spark">{sparkline(series, color)}</div>
    </div>""")


def card(title, body, sub=""):
    return H(f"""
    <div class="card">
      <div class="card-head"><span class="card-title">{esc(title)}</span>
      <span class="card-sub">{sub}</span></div>{body}
    </div>""")


# ---- time handling: live alerts keep their exact recorded time and offset ----

USER_RE = re.compile(r"Failed password for (?:invalid user )?(\S+) from")
PORT_RE = re.compile(r"\bport (\d+)")


def parse_iso(value):
    """Parse an ISO-8601 string (as written by the detector/receiver) into a datetime, or None."""
    if value is None or not isinstance(value, str):
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return None


def fmt_dt(dt) -> str:
    """'2026-12-08 14:03:21 (UTC+01:00)' - keeps the offset the event was recorded with."""
    if dt is None:
        return "n/a"
    off = dt.strftime("%z")
    label = f"UTC{off[:3]}:{off[3:]}" if off else "no timezone"
    return f"{dt:%Y-%m-%d %H:%M:%S} ({label})"


def fmt_hist(ts) -> str:
    return "n/a" if pd.isna(ts) else f"{ts:%Y-%m-%d %H:%M:%S} UTC (dataset time)"


def file_mtime(path: Path):
    return datetime.fromtimestamp(path.stat().st_mtime).astimezone() if path.exists() else None


def source_pill(data_source: str) -> str:
    if data_source == "LIVE":
        return '<span class="pill pill-live">LIVE</span>'
    return '<span class="pill pill-hist">HISTORICAL</span>'


# ---- evidence ----


def get_evidence(a):
    ev = a.get("evidence") if hasattr(a, "get") else None
    return [str(x) for x in ev] if isinstance(ev, (list, tuple)) else []


def parse_evidence(lines):
    """Split receiver-prefixed syslog lines into time / username / port / raw message."""
    rows = []
    for line in lines:
        first, _, rest = line.partition(" ")
        dt = parse_iso(first)
        user = USER_RE.search(line)
        port = PORT_RE.search(line)
        rows.append({
            "Received": fmt_dt(dt) if dt else "n/a",
            "Username": user.group(1) if user else "",
            "Port": port.group(1) if port else "",
            "_dt": dt,
            "_raw": rest if dt else line,
        })
    return rows


def present(v) -> bool:
    """True if a cell holds a real value (not None/NaN/empty)."""
    if v is None:
        return False
    if isinstance(v, float) and pd.isna(v):
        return False
    return str(v).strip() not in ("", "nan", "None", "NaT")


def _as_int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


# ---- HIGH-severity warnings (native st.error) ----


def high_warning(a):
    live = a.get("data_source") == "LIVE"
    parts = [
        f"**Alert:** {a.get('rule_name', 'n/a')}",
        f"**Rule:** `{a.get('rule_id', 'n/a')}`",
        f"**Source IP:** `{a.get('source_ip', 'n/a')}`",
        f"**Time:** {a.get('detected_at', 'n/a')}",
        "**Origin:** " + ("LIVE" if live else "HISTORICAL DATASET"),
    ]
    fa = _as_int(a.get("failed_attempts"))
    if live and fa is not None:
        parts.append(f"**Failed attempts:** {fa}")
    st.error("**HIGH SEVERITY – Immediate investigation recommended**\n\n" + "  ·  ".join(parts), icon=WARN_ICON)


def render_alert_detail(a):
    """Shared detail view used by the Alerts and Investigation pages."""
    sev = str(a.get("severity", "")).upper()
    live = a.get("data_source") == "LIVE"

    if sev == "HIGH":
        high_warning(a)

    c = SEV_COLORS.get(sev, "#94a3b8")
    st.markdown(
        f'{source_pill(a.get("data_source"))} <span class="pill" style="color:{c}">{esc(sev)}</span>'
        f' &nbsp; <span class="card-sub">{esc(a.get("alert_id", ""))}</span>',
        unsafe_allow_html=True,
    )
    st.write("**Detected at:**", a.get("detected_at", "n/a"))
    if live:
        st.caption("Exact time recorded by the live detector when the threshold was crossed.")
    else:
        st.caption("Timestamp taken from the historical dataset - not the time it was analysed.")

    rule = RULE_CATALOG.get(a.get("rule_id"))
    if rule:
        st.write("**MITRE ATT&CK:**", rule["mitre"])

    if live:
        fa, win, thr = _as_int(a.get("failed_attempts")), _as_int(a.get("window_seconds")), _as_int(a.get("threshold"))
        if fa is not None:
            extra = f" (threshold {thr})" if thr else ""
            window = f" within {win} seconds" if win else ""
            st.write(f"**Failed attempts:** {fa}{extra}{window}")

    for label, col in (("Details", "details"), ("Matched indicators", "matched_indicators")):
        v = a.get(col)
        if present(v):
            st.write(f"**{label}:**", v)

    cmd = a.get("command_excerpt")
    if present(cmd):
        st.write("**Observed command:**")
        st.code(str(cmd), language="bash")

    evidence = get_evidence(a)
    if evidence:
        rows = parse_evidence(evidence)
        users = Counter(r["Username"] for r in rows if r["Username"])
        st.write(f"**Detection evidence** - {len(evidence)} original SSH log line(s):")
        if users:
            st.write("**Targeted usernames:**", ", ".join(f"`{u}` ×{n}" for u, n in users.most_common()))
        show_df(pd.DataFrame([{k: r[k] for k in ("Received", "Username", "Port")} for r in rows]))
        st.write("**Raw log lines:**")
        st.code("\n".join(evidence), language="text")
    elif live:
        st.caption("No evidence lines were stored in this alert record.")


def build_display(df):
    """Table view: keeps the original columns, adds source/ID/flag and a readable timestamp."""
    d = df.copy()
    d["timestamp"] = d["detected_at"]
    d.insert(0, "flag", d["severity"].map(lambda s: "● HIGH" if s == "HIGH" else ""))
    d = d.rename(columns={"data_source": "source"})
    for col in ("failed_attempts", "window_seconds", "threshold"):
        if col in d.columns:
            d[col] = d[col].map(lambda v: "" if _as_int(v) is None else str(_as_int(v)))
    front = ["flag", "source", "alert_id", "timestamp", "rule_id", "rule_name", "severity",
             "source_ip", "failed_attempts"]
    front = [c for c in front if c in d.columns]
    drop = {"evidence", "detected_at", "description", "_line"}
    rest = [c for c in d.columns if c not in front and c not in drop]
    return d[front + rest]


def build_export(df):
    d = df.copy()
    if "evidence" in d.columns:
        d["evidence"] = d["evidence"].map(
            lambda v: " | ".join(str(x) for x in v) if isinstance(v, (list, tuple)) else "")
    return d.rename(columns={"data_source": "source"})


# --------------------------------------------------
# DATA
# --------------------------------------------------


def _mtime(p: Path) -> float:
    return p.stat().st_mtime if p.exists() else 0.0


@st.cache_data(show_spinner="Loading security data...")
def load_data(events_mtime, alerts_mtime, live_alerts_mtime):
    """Load historical events/alerts and live alerts. The mtimes bust the cache when files change."""
    events = pd.read_csv(DATASET_PATH, low_memory=False)
    events["timestamp"] = pd.to_datetime(events["timestamp"], errors="coerce", utc=True)

    # ---- historical alerts (unchanged detection results) ----
    hist = pd.read_csv(ALERTS_PATH, low_memory=False)
    hist["timestamp"] = pd.to_datetime(hist["timestamp"], errors="coerce", utc=True)
    hist["data_source"] = "HISTORICAL"
    if "alert_id" not in hist.columns:
        hist["alert_id"] = [f"HIST-{i:04d}" for i in range(len(hist))]
    hist["detected_at"] = hist["timestamp"].map(fmt_hist)

    # ---- live alerts (JSON Lines written by live_detector.py) ----
    meta = {"valid": 0, "malformed": 0}
    frames = [hist]

    if LIVE_ALERTS_PATH.exists() and LIVE_ALERTS_PATH.stat().st_size > 0:
        records = []
        with LIVE_ALERTS_PATH.open("r", encoding="utf-8", errors="replace") as file:
            for line_no, line in enumerate(file, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    meta["malformed"] += 1
                    continue
                if isinstance(rec, dict):
                    rec["_line"] = line_no
                    records.append(rec)
                else:
                    meta["malformed"] += 1
        meta["valid"] = len(records)

        if records:
            live = pd.DataFrame(records)
            for col in ("rule_id", "rule_name", "source_ip", "severity", "timestamp",
                        "description", "failed_attempts", "window_seconds", "evidence", "alert_id"):
                if col not in live.columns:
                    live[col] = None

            parsed = live["timestamp"].map(parse_iso)
            live["detected_at"] = parsed.map(lambda dt: fmt_dt(dt) if dt else "n/a")
            live["timestamp"] = pd.to_datetime(parsed, errors="coerce", utc=True)
            live["data_source"] = "LIVE"

            live["rule_name"] = live["rule_name"].fillna(
                live["rule_id"].map(lambda r: RULE_CATALOG.get(r, {}).get("title")))
            live["alert_id"] = live["alert_id"].fillna(
                live["_line"].map(lambda n: f"LIVE-L{int(n):04d}"))
            live["details"] = live["description"]
            live["matched_indicators"] = live.apply(
                lambda r: (f"{int(r['failed_attempts'])} failed SSH login attempts within "
                           f"{int(r['window_seconds']) if pd.notna(r['window_seconds']) else 300} seconds")
                if pd.notna(r["failed_attempts"]) else None,
                axis=1,
            )
            frames.append(live)

    alerts = pd.concat(frames, ignore_index=True, sort=False)
    alerts["severity"] = alerts["severity"].fillna("UNKNOWN").astype(str).str.strip().str.upper()
    return events, alerts, meta


@st.cache_data(show_spinner=False)
def resolve_geo(ips: tuple, event_geo: pd.DataFrame, geo_mtime: float, db_mtime: float):
    """Return (DataFrame[ip, lat, lon, country], source description)."""
    found, sources = {}, []

    if not event_geo.empty:
        for r in event_geo.itertuples(index=False):
            if pd.notna(r.lat) and pd.notna(r.lon):
                found[r.ip] = (float(r.lat), float(r.lon), "")
        sources.append("event columns")

    if GEO_CSV_PATH.exists():
        g = pd.read_csv(GEO_CSV_PATH)
        lat = first_existing(g, ["lat", "latitude"])
        lon = first_existing(g, ["lon", "lng", "longitude"])
        if lat and lon and "ip" in g.columns:
            for r in g.itertuples(index=False):
                ip = getattr(r, "ip")
                if ip not in found:
                    found[ip] = (float(getattr(r, lat)), float(getattr(r, lon)),
                                 str(getattr(r, "country", "")) if "country" in g.columns else "")
            sources.append("ip_geo.csv")

    if GEOIP_DB_PATH.exists():
        try:
            import geoip2.database  # type: ignore

            with geoip2.database.Reader(str(GEOIP_DB_PATH)) as reader:
                for ip in ips:
                    if ip in found:
                        continue
                    try:
                        c = reader.city(ip)
                        if c.location.latitude is not None:
                            found[ip] = (c.location.latitude, c.location.longitude, c.country.name or "")
                    except Exception:  # noqa: BLE001
                        continue
            sources.append("GeoLite2")
        except ImportError:
            pass

    rows = [(ip, *found[ip]) for ip in ips if ip in found]
    return pd.DataFrame(rows, columns=["ip", "lat", "lon", "country"]), ", ".join(sources)


def fetch_geo_online(ips, batch=100):
    """Look up IP locations via ip-api.com (free, no key, HTTP). Returns a DataFrame."""
    import urllib.request

    rows = []
    for i in range(0, len(ips), batch):
        chunk = list(ips[i:i + batch])
        req = urllib.request.Request(
            "http://ip-api.com/batch?fields=status,query,lat,lon,country",
            data=json.dumps(chunk).encode(),
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            for r in json.loads(resp.read().decode()):
                if r.get("status") == "success":
                    rows.append({
                        "ip": r["query"],
                        "lat": r["lat"],
                        "lon": r["lon"],
                        "country": r.get("country", ""),
                    })
    return pd.DataFrame(rows, columns=["ip", "lat", "lon", "country"])


# --------------------------------------------------
# ABOUT DIALOG (opened by clicking the logo)
# --------------------------------------------------


def about_content():
    st.markdown(f"### {PROJECT_TITLE}")
    st.write(f"**Author:** {AUTHOR}")
    st.write(f"**Class:** {CLASS_YEAR}")
    st.write(f"**Academic year:** {ACADEMIC_YEAR}")
    st.markdown(
        "**Purpose.** Mini SIEM is an academic Security Information and Event Management prototype. "
        "It analyses SSH honeypot logs, validates detection rules against a historical attack dataset, "
        "and monitors failed SSH logins from a real Ubuntu server in near real time."
    )
    st.markdown(
        "**Live pipeline.** Ubuntu Server → rsyslog → Python syslog receiver → `live_syslog.log` → "
        "live detector → `live_alerts.jsonl` → this dashboard."
    )
    st.caption(
        "Detection rules flag suspicious patterns. They do not independently confirm a successful "
        "attack or malware infection."
    )


_dialog = getattr(st, "dialog", None) or getattr(st, "experimental_dialog", None)
show_about = _dialog("About Mini SIEM")(about_content) if _dialog else None

# --------------------------------------------------
# LOAD + VALIDATE
# --------------------------------------------------

missing_files = [p for p in (DATASET_PATH, ALERTS_PATH) if not p.exists()]
if missing_files:
    st.error("Missing file(s): " + ", ".join(f"`{p}`" for p in missing_files) + ". Run `python mini-siem.py` first.")
    st.stop()

try:
    events_all, alerts_all, live_meta = load_data(
        _mtime(DATASET_PATH),
        _mtime(ALERTS_PATH),
        _mtime(LIVE_ALERTS_PATH),
    )
except Exception as error:  # noqa: BLE001
    st.error(f"Unable to load project data: {error}")
    st.stop()

for name, df, req in (("events", events_all, REQUIRED_EVENT_COLS), ("alerts", alerts_all, REQUIRED_ALERT_COLS)):
    miss = req - set(df.columns)
    if miss:
        st.error(f"The {name} file is missing columns: {', '.join(sorted(miss))}")
        st.stop()

# ---- data freshness (file modification times, shown in the local time zone) ----
now_utc = pd.Timestamp.now(tz="UTC")
mt_log, mt_live = file_mtime(LIVE_LOG_PATH), file_mtime(LIVE_ALERTS_PATH)
all_mtimes = [m for m in (file_mtime(DATASET_PATH), file_mtime(ALERTS_PATH), mt_live, mt_log) if m]
last_update = max(all_mtimes) if all_mtimes else None
last_update_txt = fmt_dt(last_update) if last_update else "n/a"

# --------------------------------------------------
# HEADER (brand | nav | filters | profile)
# --------------------------------------------------

events, alerts = events_all, alerts_all
high_count = int(alerts_all["severity"].isin(["HIGH", "CRITICAL"]).sum())

h_brand, h_nav, h_filter, h_user = st.columns([1.6, 4.6, 1.0, 1.8], vertical_alignment="center")

with h_brand:
    st.markdown(
        H('<div class="brand"><div class="brand-logo">' + icon("shield-check", 20) + '</div>'
          '<div>MINI SIEM<small>BY AMAL TLILI str &middot; 2MPSSR</small></div></div>'),
        unsafe_allow_html=True,
    )
    # Transparent button stretched over the logo (see CSS, class .st-key-logo_about).
    # No `help=` tooltip here: it wraps the button in an extra element and breaks the overlay styling.
    if st.button("About", key="logo_about"):
        if show_about:
            show_about()
        else:
            st.session_state["about_inline"] = True

with h_nav:
    page = st.radio(
        "Navigation", list(NAV), horizontal=True, key="page",
        format_func=lambda p: f"{NAV[p]}  {p}", label_visibility="collapsed",
    )

with h_filter:
    with st.popover("⚙ Filters"):
        st.caption("Date range applies to the historical dataset only. Live alerts are never hidden by it.")

        # Range comes from historical data only, so live (current) alerts don't stretch it.
        hist_ts = pd.concat(
            [events_all["timestamp"], alerts_all.loc[alerts_all["data_source"] == "HISTORICAL", "timestamp"]],
            ignore_index=True,
        ).dropna()

        if not hist_ts.empty:
            min_d, max_d = hist_ts.min().date(), hist_ts.max().date()
            rng = st.date_input(
                "Date range (historical)",
                value=(min_d, max_d),
                min_value=min_d,
                max_value=max_d,
            )
            if isinstance(rng, tuple) and len(rng) == 2:
                s = pd.Timestamp(rng[0]).tz_localize("UTC")
                e = pd.Timestamp(rng[1]).tz_localize("UTC") + pd.Timedelta(days=1)
                events = events[(events["timestamp"] >= s) & (events["timestamp"] < e)]
                in_range = (alerts["timestamp"] >= s) & (alerts["timestamp"] < e)
                alerts = alerts[(alerts["data_source"] == "LIVE") | in_range]

        types = sorted(events_all["event_type"].dropna().unique().tolist())
        sel_types = st.multiselect("Event types", types, default=types)
        events = events[events["event_type"].isin(sel_types)]

        st.checkbox(f"Auto-refresh every {AUTO_REFRESH_SECONDS}s", key="auto_refresh",
                    help="Re-reads the live alert file periodically. You can also just refresh the page.")

        if st.button("Reload data", icon=":material/refresh:"):
            st.cache_data.clear()
            st.rerun()

with h_user:
    st.markdown(
        H(f'<div class="profile"><div class="bell">{icon("bell", 21)}<b>{high_count}</b></div>'
          f'<div class="avatar">AT</div><div class="who">{AUTHOR}<small>{CLASS_YEAR} &middot; {ACADEMIC_YEAR}</small></div></div>'),
        unsafe_allow_html=True,
    )

if st.session_state.get("about_inline"):  # fallback for Streamlit versions without st.dialog
    with st.expander("About Mini SIEM", expanded=True):
        about_content()

st.write("")

# Historical and live alerts are kept apart for anything time-based, so that
# dataset timestamps (past) and live detection times (now) are never mixed on one axis.
alerts_hist = alerts[alerts["data_source"] == "HISTORICAL"]
alerts_live = alerts[alerts["data_source"] == "LIVE"]

t_valid = pd.concat([events["timestamp"], alerts_hist["timestamp"]], ignore_index=True).dropna()
t_start = t_valid.min() if not t_valid.empty else now_utc
t_end = t_valid.max() if not t_valid.empty else now_utc

# --------------------------------------------------
# DASHBOARD
# --------------------------------------------------

if page == "Dashboard":

    # ---- live HIGH banner (only when real live HIGH alerts exist)
    live_high = alerts_live[alerts_live["severity"] == "HIGH"].sort_values("timestamp", ascending=False)
    if not live_high.empty:
        top = live_high.iloc[0]
        st.error(
            f"**{len(live_high)} LIVE HIGH-severity alert(s) – Immediate investigation recommended.**  "
            f"Latest: **{top['rule_name']}** from `{top['source_ip']}` at {top['detected_at']}.",
            icon=WARN_ICON,
        )
        st.button("View live alerts →", key="goto_live", on_click=go_live)

    # ---- KPI row
    k = st.columns(4)
    kpis = [
        ("Open Alerts", f"{len(alerts):,}", "shield-alert", "#8b5cf6",
         spark_series(alerts_hist, "timestamp", t_start, t_end),
         period_delta(alerts_hist, "timestamp", t_start, t_end), "down"),
        ("Attackers Observed", f"{events['ip'].nunique():,}", "network", "#3b82f6",
         spark_series(events, "timestamp", t_start, t_end, uniq="ip"),
         period_delta(events, "timestamp", t_start, t_end, uniq="ip"), None),
        ("Sessions", f"{events['session_id'].nunique():,}", "layers", "#22c55e",
         spark_series(events, "timestamp", t_start, t_end, uniq="session_id"),
         period_delta(events, "timestamp", t_start, t_end, uniq="session_id"), None),
        ("Total Events", f"{len(events):,}", "activity", "#f59e0b",
         spark_series(events, "timestamp", t_start, t_end),
         period_delta(events, "timestamp", t_start, t_end), None),
    ]
    for col, args in zip(k, kpis):
        col.markdown(kpi_card(*args), unsafe_allow_html=True)

    st.write("")

    # ---- Map + alert distribution
    map_col, dist_col = st.columns([2.0, 1.0])

    with map_col:
        with st.container(border=True):
            st.markdown(
                H('<div class="card-head"><span class="card-title">Global Attack Origins</span>'
                  '<span class="card-sub">top sources by event volume (historical dataset)</span></div>'),
                unsafe_allow_html=True,
            )
            top_ips = tuple(events["ip"].value_counts().head(60).index.astype(str))
            lat_c = first_existing(events, ["latitude", "lat"])
            lon_c = first_existing(events, ["longitude", "lon", "lng"])
            if lat_c and lon_c:
                ev_geo = (events[events["ip"].isin(top_ips)]
                          .groupby("ip")[[lat_c, lon_c]].first().reset_index()
                          .rename(columns={lat_c: "lat", lon_c: "lon"}))
            else:
                ev_geo = pd.DataFrame(columns=["ip", "lat", "lon"])

            geo, geo_src = resolve_geo(top_ips, ev_geo, _mtime(GEO_CSV_PATH), _mtime(GEOIP_DB_PATH))

            if geo.empty:
                st.markdown(
                    "<div class='card-sub' style='margin-bottom:8px'>No location data yet. "
                    "Click the button to look up the top attacking IPs (sends those IPs to ip-api.com "
                    "and saves the result to <code>data/ip_geo.csv</code>).</div>",
                    unsafe_allow_html=True,
                )
                if st.button("Fetch attacker locations", key="fetch_geo", icon=":material/location_on:"):
                    try:
                        with st.spinner("Looking up IP locations..."):
                            new_geo = fetch_geo_online(list(top_ips))
                        if new_geo.empty:
                            st.warning("The lookup returned no locations (IPs may be private/reserved).")
                        else:
                            if GEO_CSV_PATH.exists():
                                old = pd.read_csv(GEO_CSV_PATH)
                                new_geo = pd.concat([old, new_geo]).drop_duplicates("ip", keep="last")
                            GEO_CSV_PATH.parent.mkdir(parents=True, exist_ok=True)
                            new_geo.to_csv(GEO_CSV_PATH, index=False)
                            st.rerun()
                    except Exception as err:  # noqa: BLE001
                        st.error(f"Lookup failed (check your internet connection): {err}")

                # Fallback so the card is never empty: top attackers by volume
                fb = (events["ip"].value_counts().head(8).rename_axis("IP").reset_index(name="Events"))
                fig = px.bar(fb, x="Events", y="IP", orientation="h")
                fig.update_traces(marker_color="#38bdf8")
                fig.update_yaxes(autorange="reversed", type="category")
                fig.update_layout(xaxis=dict(gridcolor="#15223a"))
                show_chart(fig, height=300)
            else:
                counts = events["ip"].value_counts()
                rank = {sv: i for i, sv in enumerate(SEVERITY_ORDER)}
                tmp = alerts.assign(_r=alerts["severity"].map(rank).fillna(99))
                worst = (tmp.sort_values("_r").drop_duplicates("source_ip")
                         .set_index("source_ip")["severity"].to_dict())
                geo["sev"] = geo["ip"].map(worst)
                geo["color"] = geo["sev"].map(SEV_COLORS).fillna(OBSERVED_COLOR)
                geo["events"] = geo["ip"].map(counts).fillna(0).astype(int)

                fig = go.Figure()
                for r in geo.head(40).itertuples():
                    fig.add_trace(go.Scattergeo(
                        lon=[r.lon, HONEYPOT["lon"]], lat=[r.lat, HONEYPOT["lat"]], mode="lines",
                        line=dict(width=1.1, color=r.color), opacity=0.55,
                        hoverinfo="skip", showlegend=False,
                    ))
                fig.add_trace(go.Scattergeo(
                    lon=geo["lon"], lat=geo["lat"], mode="markers",
                    marker=dict(size=(geo["events"].clip(lower=1) ** 0.5).clip(upper=16) + 5,
                                color=geo["color"], line=dict(width=1, color="#0b1120")),
                    text=geo.apply(lambda r: f"{r['ip']}<br>{r['events']:,} events"
                                   + (f"<br>{r['country']}" if r['country'] else "")
                                   + (f"<br>{r['sev']}" if pd.notna(r['sev']) else ""), axis=1),
                    hoverinfo="text", showlegend=False,
                ))
                fig.add_trace(go.Scattergeo(
                    lon=[HONEYPOT["lon"]], lat=[HONEYPOT["lat"]], mode="markers",
                    marker=dict(size=12, symbol="diamond", color="#ffffff", line=dict(width=2, color="#3b82f6")),
                    text=[HONEYPOT["name"]], hoverinfo="text", showlegend=False,
                ))
                fig.update_geos(
                    projection_type="natural earth", showland=True, landcolor="#16233c",
                    showcountries=True, countrycolor="#223351", showocean=False,
                    showcoastlines=False, showframe=False, bgcolor="rgba(0,0,0,0)",
                )
                show_chart(fig, height=380)
                st.caption(f"Geolocation via: {geo_src}. Showing {len(geo)} of the top {len(top_ips)} IPs. "
                           "Red/orange = IPs that triggered alerts; blue = observed only.")

    with dist_col:
        with st.container(border=True):
            st.markdown(
                H('<div class="card-head"><span class="card-title">Alert Distribution</span>'
                  '<span class="card-sub">live + historical</span></div>'),
                unsafe_allow_html=True,
            )
            if alerts.empty:
                st.info("No alerts in the selected range.")
            else:
                sev_counts = alerts["severity"].value_counts()
                order = [s for s in SEVERITY_ORDER if s in sev_counts.index] + \
                        [s for s in sev_counts.index if s not in SEVERITY_ORDER]
                total = int(sev_counts.sum())
                fig = go.Figure(go.Pie(
                    labels=order, values=[sev_counts[s] for s in order], hole=0.74, sort=False,
                    marker=dict(colors=[SEV_COLORS.get(s, "#64748b") for s in order],
                                line=dict(color="#0e1626", width=3)),
                    textinfo="none", hoverinfo="label+value+percent",
                ))
                fig.add_annotation(text=f"<b>{total:,}</b><br><span style='font-size:11px;color:#8393ab'>Total</span>",
                                   showarrow=False, font=dict(size=26, color="#e6edf7"))
                fig.update_layout(showlegend=False)
                show_chart(fig, height=210)
                legend = "".join(
                    f'<div class="legend-row"><span class="dot" style="background:{SEV_COLORS.get(s, "#64748b")}"></span>'
                    f'<span class="name">{esc(s.title())}</span>'
                    f'<span class="val">{int(sev_counts[s]):,} ({sev_counts[s] / total:.0%})</span></div>'
                    for s in order
                )
                st.markdown(H(legend), unsafe_allow_html=True)

    st.write("")

    # ---- Activity + System status
    act_col, status_col = st.columns([2.0, 1.0])

    with act_col:
        with st.container(border=True):
            st.markdown(H('<div class="card-head"><span class="card-title">Activity Timeline</span>'
                          '<span class="card-sub">historical events vs alerts</span></div>'), unsafe_allow_html=True)
            if t_valid.empty:
                st.info("No valid timestamps to plot.")
            else:
                freq = "h" if (t_end - t_start) <= pd.Timedelta(days=7) else "D"

                ev_t = (
                    events.dropna(subset=["timestamp"])
                    .set_index("timestamp")
                    .resample(freq)
                    .size()
                )

                al_t = (
                    alerts_hist.dropna(subset=["timestamp"])
                    .set_index("timestamp")
                    .resample(freq)
                    .size()
                )

                timeline = pd.concat(
                    [
                        ev_t.rename("Events"),
                        al_t.rename("Alerts"),
                    ],
                    axis=1,
                ).fillna(0)

                fig = go.Figure()
                fig.add_trace(go.Scatter(
                    x=timeline.index,
                    y=timeline["Events"],
                    name="Events",
                    fill="tozeroy",
                    line=dict(color="#3b82f6", width=2),
                    fillcolor="rgba(59,130,246,.18)",
                ))
                fig.add_trace(go.Bar(
                    x=timeline.index,
                    y=timeline["Alerts"],
                    name="Alerts",
                    marker_color="#f97316",
                    yaxis="y2",
                ))
                fig.update_layout(
                    yaxis=dict(gridcolor="#15223a"),
                    xaxis=dict(gridcolor="#15223a"),
                    yaxis2=dict(overlaying="y", side="right", showgrid=False),
                    legend=dict(orientation="h", y=1.12, x=0),
                )
                show_chart(fig, height=250)
                st.caption("Historical dataset only. Live alerts have their own timeline on the Alerts and "
                           "Investigation pages.")

    with status_col:
        geo_ok = GEO_CSV_PATH.exists() or GEOIP_DB_PATH.exists() or bool(first_existing(events_all, ["latitude", "lat"]))
        ts_quality = events_all["timestamp"].notna().mean() if len(events_all) else 0
        n_live_all = int((alerts_all["data_source"] == "LIVE").sum())

        # Live feed status from real file times (no simulated values)
        if mt_log is None:
            log_txt, log_col = "No live log yet", "#94a3b8"
        else:
            age_min = (datetime.now().astimezone() - mt_log).total_seconds() / 60
            if age_min <= LIVE_STALE_MINUTES:
                log_txt, log_col = f"Active · last line {rel_time(pd.Timestamp(mt_log), now_utc)}", "#22c55e"
            else:
                log_txt, log_col = f"Idle · last line {rel_time(pd.Timestamp(mt_log), now_utc)}", "#eab308"

        if n_live_all:
            live_txt, live_col = f"{n_live_all:,} alert(s)", "#22c55e"
        elif LIVE_ALERTS_PATH.exists():
            live_txt, live_col = "0 alerts", "#94a3b8"
        else:
            live_txt, live_col = "No live file yet", "#94a3b8"

        rows = [
            ("Detection Engine", "Operational" if len(alerts_all) else "No alerts", "#22c55e" if len(alerts_all) else "#eab308"),
            ("Event Pipeline", f"{len(events_all):,} events", "#22c55e"),
            ("Timestamp Quality", f"{ts_quality:.1%} valid", "#22c55e" if ts_quality > 0.99 else "#eab308"),
            ("Alert Store", f"{len(alerts_all):,} alerts", "#22c55e"),
            ("Live Syslog Feed", log_txt, log_col),
            ("Live Alerts", live_txt, live_col),
            ("GeoIP Enrichment", "Operational" if geo_ok else "Not configured", "#22c55e" if geo_ok else "#94a3b8"),
        ]
        if live_meta["malformed"]:
            rows.append(("Live Alert File", f"{live_meta['malformed']} malformed line(s) skipped", "#eab308"))
        body = "".join(
            f'<div class="status-row"><span>{esc(n)}</span><span class="st">'
            f'<span class="dot" style="background:{c}"></span>{esc(v)}</span></div>' for n, v, c in rows
        )
        body += (f'<div class="status-row"><span>Last Data Update</span>'
                 f'<span class="st">{esc(last_update_txt)}</span></div>')
        st.markdown(card("System Status", body), unsafe_allow_html=True)

    st.write("")

    # ---- Recent alerts + Recent detections
    left, right = st.columns([2.0, 1.0])
    latest = alerts.sort_values("timestamp", ascending=False)

    with left:
        trs = ""
        for r in latest.head(6).itertuples():
            c = SEV_COLORS.get(r.severity, "#94a3b8")
            is_live = r.data_source == "LIVE"
            ref = now_utc if is_live else t_end      # live: real "now"; historical: end of dataset
            badge = '<span class="pill pill-live">LIVE</span> ' if is_live else ""
            trs += (f'<tr><td>{badge}{esc(r.rule_id)}</td><td>{esc(r.source_ip)}</td>'
                    f'<td><span class="dot" style="background:{c}"></span> {esc(r.severity.title())}</td>'
                    f'<td>{esc(rel_time(r.timestamp, ref))}</td></tr>')
        tbl = ('<table class="tbl"><thead><tr><th>Rule</th><th>Source IP</th><th>Severity</th><th>Seen</th></tr></thead>'
               f'<tbody>{trs or "<tr><td colspan=4>No alerts</td></tr>"}</tbody></table>')
        with st.container(border=True):
            st.markdown(H('<div class="card-head"><span class="card-title">Latest Alerts</span></div>'), unsafe_allow_html=True)
            st.markdown(H(tbl), unsafe_allow_html=True)
            st.caption("LIVE = relative to now · historical = relative to the end of the dataset.")
            st.button("View all alerts →", key="all_alerts", on_click=goto, args=("Alerts",))

    with right:
        with st.container(border=True):
            st.markdown(H('<div class="card-head"><span class="card-title">Recent Detections</span></div>'), unsafe_allow_html=True)
            items = ""
            for _, r in latest.head(4).iterrows():
                c = SEV_COLORS.get(r["severity"], "#94a3b8")
                is_live = r["data_source"] == "LIVE"
                ref = now_utc if is_live else t_end
                badge = '<span class="pill pill-live">LIVE</span> ' if is_live else ""
                items += (f'<div class="case"><div><div class="t">{badge}{esc(r["rule_name"])}</div>'
                          f'<div class="id">#{esc(r["alert_id"])} &middot; {esc(r["source_ip"])}</div></div>'
                          f'<div style="text-align:right"><span class="pill" style="color:{c}">{esc(r["severity"].title())}</span>'
                          f'<div class="ago">{esc(rel_time(r["timestamp"], ref))}</div></div></div>')
            st.markdown(H(items or "<div class='card-sub'>No detections.</div>"), unsafe_allow_html=True)
            st.button("View all →", key="all_det", on_click=goto, args=("Investigation",))

    # ---- Ticker
    ticker = []
    if not events.empty:
        top_ip = events["ip"].value_counts()
        ticker.append(f'<span><span class="tag">TOP ATTACKER</span><b>{esc(top_ip.index[0])}</b> '
                      f'with {int(top_ip.iloc[0]):,} events</span>')
    ucol = first_existing(events, ["username", "user", "login"])
    if ucol and events[ucol].notna().any():
        u = events[ucol].dropna().astype(str).value_counts()
        ticker.append(f'<span><span class="tag">TOP USERNAME</span><b>{esc(u.index[0])}</b> ({int(u.iloc[0]):,} attempts)</span>')
    if not alerts.empty:
        r = alerts["rule_name"].value_counts()
        ticker.append(f'<span><span class="tag">TOP RULE</span><b>{esc(r.index[0])}</b> ({int(r.iloc[0]):,} alerts)</span>')
    if not t_valid.empty:
        ticker.append(f'<span><span class="tag">DATASET WINDOW</span>{esc(t_start.strftime("%Y-%m-%d"))} to {esc(t_end.strftime("%Y-%m-%d"))}</span>')
    ticker.append(f'<span><span class="tag">LAST UPDATE</span><b>{esc(last_update_txt)}</b></span>')
    ticker.append(f'<span style="margin-left:auto"><span class="tag">CREATED BY</span><b>{AUTHOR}</b> &middot; {CLASS_YEAR} &middot; {ACADEMIC_YEAR}</span>')
    st.markdown(H(f'<div class="ticker">{"".join(ticker)}</div>'), unsafe_allow_html=True)

    # ---- Dashboard AI SOC Assistant
    st.divider()
    st.subheader("AI SOC Analyst")
    st.caption(
        "Ask questions about your Mini SIEM alerts, suspicious IPs "
        "and detected security activity."
    )

    ai_question = st.text_input(
        "Ask a question",
        placeholder="Which IP address is the most suspicious?",
        key="dashboard_ai_question",
    )

    if st.button("Ask AI", key="dashboard_ask_ai", icon=":material/send:"):
        if not ai_question.strip():
            st.warning("Please enter a question first.")
        else:
            try:
                siem_context = {
                    "total_events": len(events),
                    "total_alerts": len(alerts),
                    "live_alerts": len(alerts_live),
                    "severity_distribution": (
                        alerts["severity"].value_counts().to_dict()
                        if not alerts.empty else {}
                    ),
                    "top_source_ips": (
                        alerts["source_ip"].value_counts().head(10).to_dict()
                        if not alerts.empty else {}
                    ),
                    "detection_rules": (
                        alerts["rule_id"].value_counts().to_dict()
                        if not alerts.empty else {}
                    ),
                }

                with st.spinner("AI SOC Analyst is analyzing your SIEM data..."):
                    st.session_state["dashboard_ai_result"] = ask_siem_question(
                        ai_question,
                        siem_context
                    )

            except Exception as err:
                st.error(f"AI assistant failed: {err}")

    if st.session_state.get("dashboard_ai_result"):
        st.markdown("#### AI Response")
        st.markdown(st.session_state["dashboard_ai_result"])

# --------------------------------------------------
# ALERTS
# --------------------------------------------------

elif page == "Alerts":
    st.subheader("Security Alert Center")
    st.caption("Review and filter alerts. LIVE alerts come from the real-time SSH pipeline; "
               "HISTORICAL alerts come from the honeypot dataset (their times are dataset times).")
    feed_txt = f"Last data update: **{last_update_txt}**"
    if mt_live:
        feed_txt += f"  ·  live alert file last written: {fmt_dt(mt_live)}"
    st.caption(feed_txt)

    if alerts.empty:
        st.info("No alerts generated.")
    else:
        f1, f2, f3, f4 = st.columns([1, 1, 1, 2])
        sel_src = f1.selectbox("Source", ["All", "Live", "Historical"], key="alert_source")
        sev_opts = [s for s in SEVERITY_ORDER if s in set(alerts["severity"])]
        sev_opts += sorted(set(alerts["severity"]) - set(sev_opts))
        sel_sev = f2.multiselect("Severity", sev_opts, default=sev_opts)
        rule_opts = sorted(alerts["rule_id"].dropna().unique().tolist())
        sel_rules = f3.multiselect("Detection rule", rule_opts, default=rule_opts)
        query = f4.text_input("Search (IP, rule, details, command, log evidence...)", placeholder="e.g. 192.168 or wget or root")

        filtered = alerts[alerts["severity"].isin(sel_sev) & alerts["rule_id"].isin(sel_rules)]
        if sel_src != "All":
            filtered = filtered[filtered["data_source"] == sel_src.upper()]
        if query:
            mask = filtered.astype(str).apply(
                lambda c: c.str.contains(query, case=False, na=False, regex=False)).any(axis=1)
            filtered = filtered[mask]
        filtered = filtered.sort_values("timestamp", ascending=False)

        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Matching alerts", f"{len(filtered):,}")
        m2.metric("Distinct IPs", f"{filtered['source_ip'].nunique():,}")
        m3.metric("High / Critical", f"{filtered['severity'].isin(['HIGH', 'CRITICAL']).sum():,}")
        m4.metric("Live alerts", f"{(filtered['data_source'] == 'LIVE').sum():,}")

        if sel_src == "Live" and filtered.empty:
            st.info("No live alerts yet. They appear here after `live_detector.py` writes to "
                    "`data/live_alerts.jsonl` and you refresh the dashboard.")

        # ---- HIGH-severity warnings: one red warning per HIGH alert, none for LOW/MEDIUM
        high = filtered[filtered["severity"] == "HIGH"]
        if not high.empty:
            st.markdown(f"#### High-severity alerts ({len(high):,})")
            try:
                box = st.container(height=330) if len(high) > 3 else st.container()
            except TypeError:  # older Streamlit without fixed-height containers
                box = st.container()
            with box:
                for _, a in high.iterrows():
                    high_warning(a)

        st.markdown("#### All matching alerts")
        show_df(style_severity(build_display(filtered)))
        st.download_button("Download filtered alerts", build_export(filtered).to_csv(index=False).encode("utf-8"),
                           file_name="mini_siem_alerts.csv", mime="text/csv", icon=":material/download:")

        # ---- Alert details + evidence
        st.markdown("#### Inspect an alert")
        pool = filtered.head(300).reset_index(drop=True)
        if pool.empty:
            st.info("No alerts match the current filters.")
        else:
            pick = st.selectbox(
                "Select an alert (newest first)",
                list(range(len(pool))),
                format_func=lambda i: (f"{pool.loc[i, 'data_source']} · {pool.loc[i, 'detected_at']} · "
                                       f"{pool.loc[i, 'rule_id']} · {pool.loc[i, 'source_ip']}"),
            )
            with st.container(border=True):
                render_alert_detail(pool.loc[pick])
            if len(filtered) > 300:
                st.caption("Showing the 300 newest matching alerts in this selector. Use the filters to narrow down.")

# --------------------------------------------------
# INVESTIGATION
# --------------------------------------------------

elif page == "Investigation":
    st.subheader("Security Investigation")
    st.caption("Examine suspicious source IPs, their alerts and raw activity.")

    if alerts.empty:
        st.info("No alerts available for investigation.")
    else:
        ranked = alerts["source_ip"].value_counts()
        live_ips = set(alerts_live["source_ip"].dropna())
        ip = st.selectbox(
            "Select source IP (ordered by alert count)", ranked.index.tolist(),
            format_func=lambda i: f"{i}  ({ranked[i]} alerts)" + ("  · LIVE" if i in live_ips else ""),
        )
        ip_alerts = alerts[alerts["source_ip"] == ip].sort_values("timestamp")
        ip_events = events[events["ip"] == ip].sort_values("timestamp")

        st.markdown(f"### Source IP: `{ip}`")
        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Alerts", len(ip_alerts))
        m2.metric("Events", f"{len(ip_events):,}")
        m3.metric("Sessions", ip_events["session_id"].nunique())
        if ip_events["timestamp"].notna().any():
            m4.metric("Active span", str(ip_events["timestamp"].max() - ip_events["timestamp"].min()).split(".")[0])
        else:
            m4.metric("Active span", "n/a")

        tab_a, tab_t, tab_e = st.tabs(["Alerts", "Activity timeline", "Raw events"])

        with tab_a:
            for _, a in ip_alerts.iterrows():
                flag = "[HIGH] " if a["severity"] == "HIGH" else ""
                tag = "[LIVE] " if a["data_source"] == "LIVE" else ""

                with st.expander(f"{flag}{tag}{a['rule_id']} - {a.get('rule_name', '')}"):
                    render_alert_detail(a)

                    st.divider()
                    st.markdown("#### AI SOC Assistant")
                    st.caption(
                        "Use AI to explain this alert, assess its risk, "
                        "and suggest investigation steps."
                    )

                    if st.button(
                        "Analyze with AI",
                        key=f"ai_analyze_{a['alert_id']}",
                        icon=":material/insights:",
                    ):
                        st.session_state[f"ai_result_{a['alert_id']}"] = None

                        try:
                            with st.spinner("AI SOC Analyst is analyzing the alert..."):
                                alert_data = a.to_dict()

                                result = analyze_alert(alert_data)

                            st.session_state[f"ai_result_{a['alert_id']}"] = result

                        except Exception as err:
                            st.error(f"AI analysis failed: {err}")

                    ai_result = st.session_state.get(
                        f"ai_result_{a['alert_id']}"
                    )

                    if ai_result:
                        st.markdown("**AI Analysis**")
                        st.markdown(ai_result)

        with tab_t:
            shown = False

            if ip_events["timestamp"].notna().any():
                fig = px.scatter(ip_events.dropna(subset=["timestamp"]), x="timestamp", y="event_type",
                                 color="event_type", hover_data=["session_id"])
                for ts in ip_alerts.loc[ip_alerts["data_source"] == "HISTORICAL", "timestamp"].dropna():
                    fig.add_vline(x=ts, line_dash="dot", line_color="#ef4444")
                fig.update_layout(showlegend=False)
                show_chart(fig, height=350)
                st.caption("Historical dataset events. Red dotted lines mark when historical alerts fired.")
                shown = True

            # Live failed attempts rebuilt from the stored evidence (real log lines, no estimates)
            live_rows, seen_raw = [], set()
            for _, a in ip_alerts[ip_alerts["data_source"] == "LIVE"].iterrows():
                for r in parse_evidence(get_evidence(a)):
                    if r["_dt"] is not None and r["_raw"] not in seen_raw:
                        seen_raw.add(r["_raw"])
                        live_rows.append({
                            "Time (local)": r["_dt"].astimezone().replace(tzinfo=None),
                            "Username": r["Username"] or "unknown",
                        })
            if live_rows:
                st.markdown("**Live failed SSH attempts**")
                fig = px.scatter(pd.DataFrame(live_rows), x="Time (local)", y="Username", color="Username")
                for ts in ip_alerts.loc[ip_alerts["data_source"] == "LIVE", "timestamp"].dropna():
                    fig.add_vline(x=ts.to_pydatetime().astimezone().replace(tzinfo=None),
                                  line_dash="dot", line_color="#ef4444")
                fig.update_layout(showlegend=False)
                show_chart(fig, height=300)
                st.caption("Each dot is one failed login line from the alert evidence. "
                           "Red dotted lines mark when the live alerts fired.")
                shown = True

            if not shown:
                st.info("No timestamped events for this IP.")

        with tab_e:
            show_df(ip_events.head(1000))
            if len(ip_events) > 1000:
                st.caption(f"Showing first 1,000 of {len(ip_events):,} events.")
            if ip_events.empty and ip in live_ips:
                st.caption("This IP was seen by the live pipeline only. Its original log lines are in the "
                           "alert evidence (Alerts tab).")
            st.download_button("Download events for this IP", ip_events.to_csv(index=False).encode("utf-8"),
                               file_name=f"events_{ip}.csv", mime="text/csv", icon=":material/download:")

# --------------------------------------------------
# DETECTION RULES
# --------------------------------------------------

elif page == "Detection Rules":
    st.subheader("Detection Engine")
    st.caption("Rules implemented in the Python detection engines. Counts are live.")
    counts = alerts["rule_id"].value_counts().to_dict() if not alerts.empty else {}

    for rule_id, rule in RULE_CATALOG.items():
        with st.container(border=True):
            st.markdown(f"### {rule_id} - {rule['title']}")
            c1, c2 = st.columns([3, 1])
            c1.markdown(f"- **Type:** {rule['type']}\n- **Severity:** {rule['severity']}\n"
                        f"- **Purpose:** {rule['purpose']}\n- **Condition:** {rule['condition']}\n"
                        f"- **MITRE ATT&CK:** {rule['mitre']}")
            c2.metric("Alerts (current view)", counts.get(rule_id, 0))
            sub = alerts[alerts["rule_id"] == rule_id]
            if not sub.empty:
                c2.caption("Latest: " + str(sub.sort_values("timestamp").iloc[-1]["detected_at"]))

    unknown = set(counts) - set(RULE_CATALOG)
    if unknown:
        st.warning(f"Alerts found for undocumented rules: {', '.join(sorted(unknown))}")
    st.info("These rules identify suspicious patterns. They do not independently confirm a successful attack or malware infection.")


# --------------------------------------------------
# FOOTER (non-dashboard pages; the dashboard uses the ticker)
# --------------------------------------------------

if page != "Dashboard":
    st.markdown("---")
    st.caption(f"MINI SIEM | Created by {AUTHOR} | {CLASS_YEAR} | {ACADEMIC_YEAR} | "
               f"Last data update: {last_update_txt} | Python • Pandas • Streamlit • Plotly")

# --------------------------------------------------
# OPTIONAL AUTO-REFRESH (off by default; toggle in Filters)
# --------------------------------------------------

if st.session_state.get("auto_refresh"):
    time.sleep(AUTO_REFRESH_SECONDS)
    st.rerun()