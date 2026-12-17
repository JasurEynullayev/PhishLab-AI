"""Reusable Streamlit UI components. All dynamic text is HTML-escaped (uploaded content is untrusted)."""
from __future__ import annotations

import html
from pathlib import Path

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from core.predictor import ML_WEIGHT, RULE_WEIGHT
from core.report_generator import result_to_json
from core.risk_engine import get_thresholds
from . import theme as T

ROOT = Path(__file__).resolve().parent.parent


def esc(x) -> str:
    return html.escape(str(x), quote=True)


def inject_css() -> None:
    st.markdown(f"<style>{T.CSS}</style>", unsafe_allow_html=True)


def logo_svg() -> str:
    try:
        return (ROOT / "assets" / "logo.svg").read_text(encoding="utf-8")
    except OSError:
        return ""


def hero(title: str, subtitle: str, icon: str) -> None:
    st.markdown(f'<div class="pl-hero"><div class="pl-hero-icon">{icon}</div><div><h1>{esc(title)}</h1><p>{esc(subtitle)}</p></div></div>',
                unsafe_allow_html=True)


def card(title: str, body_html: str) -> None:
    """body_html must already be safe (escaped by the caller)."""
    st.markdown(f'<div class="pl-card"><h4>{esc(title)}</h4>{body_html}</div>', unsafe_allow_html=True)


def note(text: str) -> None:
    st.markdown(f'<div class="pl-note">{esc(text)}</div>', unsafe_allow_html=True)


def stat_card(label: str, value, hint: str = "", accent: str = T.CYAN) -> None:
    st.markdown(f'<div class="pl-stat" style="--c:{accent}"><div class="pl-stat-val">{esc(value)}</div>'
                f'<div class="pl-stat-lab">{esc(label)}</div><div class="pl-stat-hint">{esc(hint)}</div></div>', unsafe_allow_html=True)


def level_badge(level: str) -> str:
    c = T.LEVEL_COLORS.get(level, T.MUTED)
    return f'<span class="pl-badge" style="--c:{c}">{esc(level)}</span>'


def style_fig(fig: go.Figure, height: int = 320) -> go.Figure:
    fig.update_layout(height=height, margin=dict(l=10, r=10, t=40, b=10), paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                      font=dict(color=T.TEXT, family="IBM Plex Sans, Segoe UI, sans-serif"), title_font=dict(size=15),
                      legend=dict(bgcolor="rgba(0,0,0,0)"))
    fig.update_xaxes(gridcolor="#18264a", zerolinecolor="#18264a")
    fig.update_yaxes(gridcolor="#18264a", zerolinecolor="#18264a")
    return fig


def show_fig(fig: go.Figure, key: str) -> None:
    st.plotly_chart(fig, key=key, config={"displayModeBar": False})


def gauge(score: int, level: str, key: str) -> None:
    color = T.LEVEL_COLORS.get(level, T.CYAN)
    t = get_thresholds()
    steps = [{"range": [0, t["medium"]], "color": "rgba(34,197,94,.16)"}, {"range": [t["medium"], t["high"]], "color": "rgba(234,179,8,.16)"},
             {"range": [t["high"], t["critical"]], "color": "rgba(249,115,22,.18)"}, {"range": [t["critical"], 100], "color": "rgba(239,68,68,.20)"}]
    fig = go.Figure(go.Indicator(mode="gauge+number", value=score, number={"font": {"size": 46, "color": color}},
                                 gauge={"axis": {"range": [0, 100], "tickcolor": T.MUTED}, "bar": {"color": color, "thickness": .28},
                                        "bgcolor": "rgba(0,0,0,0)", "borderwidth": 0, "steps": steps}))
    style_fig(fig, 215).update_layout(margin=dict(l=20, r=20, t=15, b=0))
    show_fig(fig, key)


def indicator_list(inds: list[dict]) -> None:
    if not inds:
        st.markdown('<div class="pl-note">No significant indicators detected.</div>', unsafe_allow_html=True)
        return
    parts = []
    for i in inds:
        c = T.SEV_COLORS.get(i["severity"], T.MUTED)
        ev = f'<div class="pl-ev">{esc(i["evidence"])}</div>' if i.get("evidence") else ""
        parts.append(f'<div class="pl-ind" style="--c:{c}"><div class="pl-ind-top"><span class="pl-ind-name">{esc(i["name"])}</span>'
                     f'<span class="pl-pill" style="--c:{c}">{T.SEV_AZ.get(i["severity"], "")} · +{int(i["weight"])}</span></div>'
                     f'<div class="pl-ind-desc">{esc(i["description"])}</div>{ev}</div>')
    st.markdown("".join(parts), unsafe_allow_html=True)


def url_table(rows: list[dict], key: str) -> None:
    if not rows:
        st.caption("No URLs were found.")
        return
    df = pd.DataFrame([{"URL": r["url"], "Risk Score": r["score"], "Level": r["level"], "Indicators": ", ".join(r.get("indicators", []))} for r in rows])
    st.dataframe(df, hide_index=True, key=key, column_config={"Risk Score": st.column_config.ProgressColumn("Risk Score", min_value=0, max_value=100, format="%d")})


def ml_panel(res: dict, key: str) -> None:
    """Rule score, ML class and ML probability are shown separately on purpose."""
    d, ml = res["details"], res.get("ml") or {}
    c1, c2, c3, c4 = st.columns(4)
    def box(col, label, val, sub, ai=False):
        col.markdown(f'<div class="pl-box {"pl-box-ai" if ai else ""}"><div class="pl-box-lab">{esc(label)}</div>'
                     f'<div class="pl-box-val">{esc(val)}</div><div class="pl-box-sub">{esc(sub)}</div></div>', unsafe_allow_html=True)
    box(c1, "Rule-based risk score", f'{d.get("rule_score", res["score"])}/100', "Transparent weighted rules")
    if ml.get("available"):
        box(c2, "ML classification", ml["label"].capitalize(), "Random Forest (user-trained)", True)
        box(c3, "ML class probability", f'{ml["phishing_probability"] * 100:.1f}%', "P(phishing) - not a safety guarantee", True)
    else:
        box(c2, "ML classification", "Not available", "No valid trained model", True)
        box(c3, "ML class probability", "Not available", "Rule-based mode", True)
    box(c4, "Final risk score", f'{res["score"]}/100', "Hybrid" if ml.get("available") else "Equals rule-based score")
    if ml.get("available"):
        st.caption(f"Hybrid score = {RULE_WEIGHT:.1f} × rule score + {ML_WEIGHT:.1f} × (ML phishing probability × 100). {ml['note']}")
        m = ml.get("metrics") or {}
        if m:
            with st.expander("Model evaluation (computed by train_model.py on a held-out split of your dataset)"):
                st.json(m)
    else:
        st.caption(ml.get("reason", "") + " The rule-based engine is fully functional without a model.")
    shap_vals = d.get("shap")
    if shap_vals:
        names = [n for n, _ in shap_vals][::-1]
        vals = [v for _, v in shap_vals][::-1]
        fig = go.Figure(go.Bar(x=vals, y=names, orientation="h", marker_color=[T.RED if v > 0 else T.BLUE for v in vals]))
        fig.update_layout(title="SHAP: feature contributions to the 'phishing' class")
        show_fig(style_fig(fig, 340), f"{key}_shap")
        st.caption("Red bars push the model toward 'phishing', blue bars toward 'legitimate'.")
    elif ml.get("available"):
        st.caption("SHAP explanation is unavailable (the shap package may be missing).")


def render_result(res: dict, key: str) -> None:
    """Standard result panel: gauge + verdict + tabs."""
    left, right = st.columns([1, 2])
    with left:
        gauge(res["score"], res["level"], f"{key}_gauge")
        st.markdown(f'<div style="text-align:center">{level_badge(res["level"])}<div class="pl-verdict">{esc(res["verdict"])}</div></div>', unsafe_allow_html=True)
    with right:
        inds = res["indicators"]
        flagged = [i for i in inds if i["weight"] > 0]
        c1, c2, c3 = st.columns(3)
        with c1:
            stat_card("Təhlükə Səviyyəsi", T.LEVEL_AZ.get(res["level"], ""), res["level"], T.LEVEL_COLORS.get(res["level"], T.CYAN))
        with c2:
            stat_card("Aşkarlanan indikatorlar", len(flagged), f"{sum(1 for i in flagged if i['severity'] == 'high')} yüksək ciddilik", T.ORANGE)
        with c3:
            stat_card("Analiz olunan URL-lər", len(res["details"].get("urls", [])), "linklərə daxil olunmayıb", T.PURPLE)
    tabs = ["İndikatorlar", "Tövsiyələr", "Texniki detallar"]
    has_ml = "features" in res["details"]
    if has_ml:
        tabs.insert(1, "Hybrid / ML")
    if res["details"].get("urls") and not has_ml:
        tabs.insert(1, "URL-lər")
    objs = st.tabs(tabs)
    for name, tab in zip(tabs, objs):
        with tab:
            if name == "İndikatorlar":
                indicator_list(res["indicators"])
            elif name == "Hybrid / ML":
                ml_panel(res, key)
            elif name == "URL-lər":
                url_table(res["details"]["urls"], f"{key}_urls")
            elif name == "Tövsiyələr":
                st.markdown("".join(f'<div class="pl-ind" style="--c:{T.CYAN}"><div class="pl-ind-desc" style="margin:0;color:#d5def0">{esc(r)}</div></div>' for r in res["recommendations"]),
                            unsafe_allow_html=True)
            else:
                details = {k: v for k, v in res["details"].items() if k not in ("shap",)}
                if has_ml:
                    st.dataframe(pd.DataFrame({"Feature": list(details["features"]), "Value": list(details["features"].values())}), hide_index=True, key=f"{key}_feat")
                    details = {k: v for k, v in details.items() if k != "features"}
                st.json(details, expanded=False)
    st.download_button("Nəticəni JSON kimi yüklə", result_to_json(res), file_name=f"phishlab_{key}.json", mime="application/json", key=f"{key}_dl")
