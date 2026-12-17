"""Design tokens and global CSS for the PhishLab AI interface."""

BG, PANEL, PANEL_2, LINE = "#0a1020", "#101a30", "#0c1426", "#1c2a49"
TEXT, MUTED = "#e6edf7", "#8fa0bd"
CYAN, BLUE, PURPLE = "#22d3ee", "#3b82f6", "#a78bfa"
GREEN, YELLOW, ORANGE, RED = "#22c55e", "#eab308", "#f97316", "#ef4444"

LEVEL_COLORS = {"LOW RISK": GREEN, "MEDIUM RISK": YELLOW, "HIGH RISK": ORANGE, "CRITICAL RISK": RED}
LEVEL_AZ = {"LOW RISK": "Aşağı", "MEDIUM RISK": "Orta", "HIGH RISK": "Yüksək", "CRITICAL RISK": "Kritik"}
SEV_COLORS = {"info": "#64748b", "low": BLUE, "medium": YELLOW, "high": RED}
SEV_AZ = {"info": "Məlumat", "low": "Aşağı", "medium": "Orta", "high": "Yüksək"}

CSS = """
@import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@400;500;600;700&family=IBM+Plex+Mono:wght@400;500&display=swap');
html, body, .stApp, [class*="css"] { font-family: 'IBM Plex Sans', 'Segoe UI', system-ui, sans-serif; }
.stApp { background: #0a1020; color: #e6edf7; }
header[data-testid="stHeader"] { background: transparent; }
#MainMenu, footer { visibility: hidden; }
.block-container { padding-top: 2.2rem; padding-bottom: 4rem; max-width: 1240px; }

/* ---------- sidebar ---------- */
section[data-testid="stSidebar"] { background: #0b1324; border-right: 1px solid #1a2744; }
section[data-testid="stSidebar"] .block-container { padding-top: 1.4rem; }
.pl-brand { display:flex; align-items:center; gap:.75rem; padding:.2rem .3rem 1.1rem; }
.pl-brand svg { width:40px; height:40px; flex:none; }
.pl-brand-name { font-size:1.25rem; font-weight:700; letter-spacing:.2px; line-height:1.1; }
.pl-brand-name span { color:#a78bfa; }
.pl-brand-sub { font-size:.72rem; color:#8fa0bd; margin-top:2px; }
section[data-testid="stSidebar"] div[role="radiogroup"] { gap:.2rem; }
section[data-testid="stSidebar"] div[role="radiogroup"] > label {
  padding:.58rem .8rem; border-radius:10px; border:1px solid transparent; width:100%; cursor:pointer; transition:background .15s;
}
section[data-testid="stSidebar"] div[role="radiogroup"] > label:hover { background:#111c36; }
section[data-testid="stSidebar"] div[role="radiogroup"] > label > div:first-child { display:none; }
section[data-testid="stSidebar"] div[role="radiogroup"] > label:has(input:checked) {
  background: linear-gradient(90deg, rgba(34,211,238,.14), rgba(34,211,238,.03)); border:1px solid rgba(34,211,238,.35);
}
.pl-side-card { background:#0f1930; border:1px solid #1c2a49; border-radius:12px; padding:.8rem .9rem; margin-top:.9rem; font-size:.82rem; }
.pl-side-row { display:flex; justify-content:space-between; align-items:center; padding:.18rem 0; color:#8fa0bd; }
.pl-dot { display:inline-block; width:8px; height:8px; border-radius:50%; margin-right:.45rem; }
.pl-fine { font-size:.72rem; color:#6b7c9c; line-height:1.45; margin-top:.9rem; }

/* ---------- page header ---------- */
.pl-hero { display:flex; gap:1rem; align-items:center; margin-bottom:1.4rem; }
.pl-hero-icon { width:46px; height:46px; border-radius:12px; display:flex; align-items:center; justify-content:center;
  background:#101c38; border:1px solid #1f3158; color:#22d3ee; font-size:1.35rem; flex:none; }
.pl-hero h1 { margin:0; font-size:1.75rem; font-weight:650; letter-spacing:-.2px; padding:0; }
.pl-hero p { margin:.15rem 0 0; color:#8fa0bd; font-size:.95rem; max-width:760px; }

/* ---------- cards ---------- */
.pl-card { background:#101a30; border:1px solid #1c2a49; border-radius:14px; padding:1.05rem 1.2rem; margin-bottom:1rem; }
.pl-card h4 { margin:0 0 .45rem; font-size:1.02rem; font-weight:600; }
.pl-card p, .pl-card li { color:#b5c2da; font-size:.92rem; line-height:1.55; }
.pl-card ul { margin:.3rem 0 0 1.1rem; padding:0; }
.pl-note { border-left:3px solid #a78bfa; background:rgba(167,139,250,.07); border-radius:0 10px 10px 0; padding:.7rem 1rem; color:#c6cfe3; font-size:.86rem; margin:.4rem 0 1rem; }
.pl-stat { background:#101a30; border:1px solid #1c2a49; border-radius:14px; padding:1rem 1.15rem; border-top:3px solid var(--c); min-height:112px; }
.pl-stat-val { font-size:2.15rem; font-weight:650; line-height:1.1; font-variant-numeric: tabular-nums; }
.pl-stat-lab { color:#c6cfe3; font-size:.9rem; margin-top:.25rem; }
.pl-stat-hint { color:#7587a8; font-size:.76rem; margin-top:.1rem; }
.pl-badge { display:inline-block; padding:.28rem .75rem; border-radius:999px; font-weight:600; font-size:.85rem; border:1px solid var(--c); color:var(--c); background:color-mix(in srgb, var(--c) 12%, transparent); }
.pl-verdict { color:#c6cfe3; font-size:.92rem; margin-top:.5rem; }
.pl-pill { font-size:.72rem; padding:.12rem .5rem; border-radius:6px; color:var(--c); border:1px solid var(--c); white-space:nowrap; }

/* ---------- indicators ---------- */
.pl-ind { background:#0d1730; border:1px solid #1a2849; border-left:3px solid var(--c); border-radius:10px; padding:.7rem .9rem; margin-bottom:.55rem; }
.pl-ind-top { display:flex; justify-content:space-between; align-items:center; gap:.8rem; }
.pl-ind-name { font-weight:600; font-size:.95rem; }
.pl-ind-desc { color:#a9b8d3; font-size:.86rem; margin-top:.25rem; line-height:1.5; }
.pl-ev { font-family:'IBM Plex Mono', Consolas, monospace; font-size:.76rem; color:#7dd3fc; background:#09112a; border-radius:6px; padding:.3rem .5rem; margin-top:.4rem; word-break:break-all; }

/* ---------- ML panel boxes ---------- */
.pl-box { border:1px solid #1f3158; border-radius:12px; padding:.8rem 1rem; background:#0d1730; height:100%; }
.pl-box-ai { border-color:rgba(167,139,250,.45); background:rgba(167,139,250,.06); }
.pl-box-lab { color:#8fa0bd; font-size:.8rem; }
.pl-box-val { font-size:1.55rem; font-weight:650; margin-top:.15rem; }
.pl-box-sub { color:#7587a8; font-size:.74rem; margin-top:.15rem; }
.pl-code { font-family:'IBM Plex Mono', Consolas, monospace; background:#09112a; border:1px solid #1a2849; border-radius:10px; padding:.8rem 1rem; color:#7dd3fc; word-break:break-all; font-size:.88rem; }

/* ---------- widgets ---------- */
[data-testid="stFileUploaderDropzone"] { background:#0d1730; border:1.5px dashed #2b4a7a; border-radius:14px; padding:1.6rem; }
[data-testid="stFileUploaderDropzone"]:hover { border-color:#22d3ee; background:#0f1c3a; }
.stButton > button, .stDownloadButton > button { border-radius:10px; border:1px solid #2b4a7a; background:#12203f; color:#e6edf7; font-weight:600; padding:.5rem 1.2rem; }
.stButton > button:hover, .stDownloadButton > button:hover { border-color:#22d3ee; color:#22d3ee; }
.stButton > button[kind="primary"] { background:#0e7490; border-color:#22d3ee; color:#fff; }
.stButton > button[kind="primary"]:hover { background:#0891b2; color:#fff; }
.stTextInput input, .stTextArea textarea { background:#0d1730; border:1px solid #2b3f66; border-radius:10px; color:#e6edf7; font-family:'IBM Plex Mono', Consolas, monospace; }
.stTabs [data-baseweb="tab-list"] { gap:.4rem; border-bottom:1px solid #1c2a49; }
.stTabs [data-baseweb="tab"] { background:transparent; padding:.5rem .9rem; border-radius:8px 8px 0 0; }
.stTabs [aria-selected="true"] { color:#22d3ee; }
[data-testid="stExpander"] { border:1px solid #1c2a49; border-radius:12px; background:#0e182f; }
[data-testid="stDataFrame"] { border:1px solid #1c2a49; border-radius:10px; }
@media (max-width: 720px) { .pl-hero h1 { font-size:1.4rem; } .pl-stat-val { font-size:1.7rem; } }
"""
