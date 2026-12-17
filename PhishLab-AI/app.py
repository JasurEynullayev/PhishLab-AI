"""PhishLab AI - Multi-Format Intelligent Threat Detection Platform (Streamlit entry point).

Run with:  streamlit run app.py
Static analysis only: nothing uploaded is executed, rendered or visited.
"""
from __future__ import annotations

import uuid
from datetime import datetime

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from analyzers import SUPPORTED_EXTENSIONS, analyze_email, analyze_qr, analyze_upload, analyze_url
from analyzers.qr_analyzer import draw_overlay
from core import predictor
from core.report_generator import (DISCLAIMER, dataframe_to_csv, history_to_csv, history_to_dataframe, history_to_json)
from core.risk_engine import (CRITICAL, HIGH, LEVEL_ORDER, LOW, MEDIUM, get_thresholds, level_rank, reset_thresholds, set_thresholds)
from core.batch import read_batch_csv
from core.utils import MAX_UPLOAD_BYTES, ValidationError, validate_upload
from generate_samples import SAMPLE_URLS, build_samples
from ui import theme as T
from ui.components import (card, esc, hero, indicator_list, inject_css, level_badge, logo_svg, note, render_result, show_fig, stat_card, style_fig)

st.set_page_config(page_title="PhishLab AI", page_icon="🛡️", layout="wide", initial_sidebar_state="expanded")
inject_css()

PAGES = {
    "overview": ("Ümumi İcmal", ":material/dashboard:"),
    "files": ("Fayl Analizi", ":material/folder_open:"),
    "qr": ("QR Code Scanner", ":material/qr_code_scanner:"),
    "url": ("URL Threat Analysis", ":material/link:"),
    "email": ("Email Security", ":material/mail:"),
    "batch": ("Batch Analysis", ":material/table_view:"),
    "history": ("Scan History", ":material/history:"),
}
MAX_BATCH_URLS = 2000

# --------------------------------------------------------------------------- #
# Session state
# --------------------------------------------------------------------------- #
for k, v in {"history": [], "file_results": None, "qr_state": None, "url_state": None, "email_state": None,
             "batch_state": None, "th": dict(get_thresholds())}.items():
    st.session_state.setdefault(k, v)
try:  # thresholds are configurable and applied on every run
    set_thresholds(**st.session_state["th"])
except ValueError:
    reset_thresholds()


def record_scan(res: dict, category: str, demo: bool = False) -> None:
    """Add a scan to the in-session history. Only indicators are kept, never file contents."""
    n = len(st.session_state.history) + 1
    st.session_state.history.append({
        "scan_id": f"PL-{n:04d}-{uuid.uuid4().hex[:4]}", "target": ("[DEMO] " if demo else "") + res["target"][:200],
        "scan_type": res["scan_type"], "category": category, "verdict": res["verdict"], "risk_score": res["score"],
        "risk_level": res["level"], "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "urls_analyzed": len(res["details"].get("urls", [])), "demo": demo,
        "indicators": [{"name": i["name"], "severity": i["severity"], "weight": i["weight"], "description": i["description"],
                        "evidence": i["evidence"][:200]} for i in res["indicators"]],
        "recommendations": res["recommendations"],
    })


def safe_error(exc: Exception) -> str:
    if isinstance(exc, (ValidationError, ValueError)):
        return str(exc)
    return "The item could not be analysed safely (it may be malformed). No content was executed."


# --------------------------------------------------------------------------- #
# Sidebar
# --------------------------------------------------------------------------- #
def sidebar() -> str:
    with st.sidebar:
        st.markdown(f'<div class="pl-brand">{logo_svg()}<div><div class="pl-brand-name">PhishLab <span>AI</span></div>'
                    '<div class="pl-brand-sub">Multi-Format Threat Detection</div></div></div>', unsafe_allow_html=True)
        page = st.radio("Naviqasiya", list(PAGES), format_func=lambda k: f"{PAGES[k][1]} {PAGES[k][0]}", label_visibility="collapsed", key="nav")
        ml = predictor.get_status()
        dot = lambda c: f'<span class="pl-dot" style="background:{c}"></span>'
        st.markdown('<div class="pl-side-card"><b>Sistem statusu</b>'
                    f'<div class="pl-side-row"><span>{dot(T.GREEN)}Rule engine</span><span>aktiv</span></div>'
                    f'<div class="pl-side-row"><span>{dot(T.PURPLE if ml["available"] else T.YELLOW)}ML model</span><span>{"aktiv" if ml["available"] else "yoxdur"}</span></div>'
                    f'<div class="pl-side-row"><span>{dot(T.CYAN)}Bu sessiyada skan</span><span>{len(st.session_state.history)}</span></div></div>', unsafe_allow_html=True)
        with st.expander("Risk hədləri"):
            th = st.session_state["th"]
            m = st.number_input("Medium ≥", 1, 98, th["medium"])
            h = st.number_input("High ≥", 2, 99, th["high"])
            c = st.number_input("Critical ≥", 3, 100, th["critical"])
            if st.button("Tətbiq et", key="apply_th"):
                try:
                    set_thresholds(int(m), int(h), int(c))
                    st.session_state["th"] = {"medium": int(m), "high": int(h), "critical": int(c)}
                    st.rerun()
                except ValueError as e:
                    st.error(str(e))
            if st.button("Sıfırla", key="reset_th"):
                reset_thresholds()
                st.session_state["th"] = dict(get_thresholds())
                st.rerun()
        st.markdown('<div class="pl-fine">Statik analiz aləti. Heç bir fayl icra olunmur, heç bir link açılmır. Təhsil məqsədlidir; sertifikatlı antivirus və ya korporativ malware sandbox deyil.</div>', unsafe_allow_html=True)
    return page


# --------------------------------------------------------------------------- #
# Demo mode: runs the REAL analyzers on harmless generated samples
# --------------------------------------------------------------------------- #
def run_demo() -> None:
    for s in build_samples():
        try:
            record_scan(analyze_upload(s["name"], s["data"]).to_dict(), "file", demo=True)
        except Exception:
            continue
    for u in SAMPLE_URLS:
        try:
            record_scan(analyze_url(u).to_dict(), "url", demo=True)
        except Exception:
            continue


# --------------------------------------------------------------------------- #
# Page 1: Overview
# --------------------------------------------------------------------------- #
def page_overview() -> None:
    hero("Ümumi İcmal", "PDF, DOCX, XLSX, HTML, QR kod, URL və e-poçt məzmununu icra etmədən analiz edən, izah olunan risk qiymətləndirməsi verən platforma.", "🛡️")
    h = st.session_state.history
    left, right = st.columns([3, 2])
    with left:
        card("PhishLab AI nə edir?", "<p>Hər analiz eyni mühərrikdən keçir: aşkarlanan indikatorlar çəkilərlə birləşdirilir, 0–100 risk balı və təhlükə səviyyəsi hesablanır, "
             "hər indikator izah olunur və tövsiyə olunan addımlar göstərilir. URL-lər üçün şəffaf qaydalar və istəyə görə sizin öz datasetinizdə öyrədilmiş Random Forest modeli birlikdə işləyir.</p>")
    with right:
        card("Məhdudiyyət", "<p>Bu alət statik analiz aparan təhsil məqsədli qiymətləndirmə vasitəsidir. Nəticələr şübhə əlamətləridir, zərərli niyyətin sübutu deyil.</p>")

    files = [r for r in h if r["category"] == "file"]
    threats = [r for r in h if level_rank(r["risk_level"]) >= level_rank(HIGH)]
    sus_files = [r for r in files if level_rank(r["risk_level"]) >= level_rank(MEDIUM)]
    cols = st.columns(4)
    with cols[0]: stat_card("Skan edilmiş fayllar", len(files), "bu sessiya", T.CYAN)
    with cols[1]: stat_card("Analiz edilmiş URL-lər", sum(r["urls_analyzed"] for r in h), "fayl və e-poçtlardakılar daxil", T.BLUE)
    with cols[2]: stat_card("Potensial təhdidlər", len(threats), "HIGH və CRITICAL", T.RED)
    with cols[3]: stat_card("Şübhəli fayllar", len(sus_files), "MEDIUM və yuxarı", T.ORANGE)
    st.write("")

    if not h:
        card("Hələ skan yoxdur", "<p>Fayl, URL, QR kod və ya e-poçt analiz edin. İstəsəniz, zərərsiz təhsil nümunələri üzərində real analizatorları işə salan demo rejimini başladın.</p>")
        if st.button("Demo rejimini başlat", type="primary"):
            run_demo()
            st.rerun()
        return

    c1, c2 = st.columns(2)
    counts = pd.Series([r["risk_level"] for r in h]).value_counts().reindex(LEVEL_ORDER).fillna(0)
    fig = go.Figure(go.Pie(labels=list(counts.index), values=list(counts.values), hole=.62, marker_colors=[T.LEVEL_COLORS[l] for l in counts.index], sort=False))
    fig.update_layout(title="Təhlükə səviyyələrinin paylanması")
    with c1: show_fig(style_fig(fig, 330), "ov_threat")
    types = pd.Series([r["scan_type"] for r in h]).value_counts()
    fig = go.Figure(go.Bar(x=list(types.index), y=list(types.values), marker_color=T.BLUE))
    fig.update_layout(title="Skan növlərinin paylanması")
    with c2: show_fig(style_fig(fig, 330), "ov_types")

    df = pd.DataFrame(h)
    df["time"] = pd.to_datetime(df["timestamp"])
    fig = px.scatter(df, x="time", y="risk_score", color="risk_level", color_discrete_map=T.LEVEL_COLORS, hover_data=["target", "scan_type"],
                     category_orders={"risk_level": LEVEL_ORDER}, title="Təhlükəsizlik fəaliyyəti zaman xətti")
    fig.update_traces(marker=dict(size=11, line=dict(width=1, color="#0a1020")))
    fig.update_yaxes(range=[-3, 103], title="Risk score")
    fig.update_xaxes(title="")
    show_fig(style_fig(fig, 300), "ov_timeline")

    st.markdown("##### Son skan fəaliyyətləri")
    recent = history_to_dataframe(h[::-1][:8])[["timestamp", "scan_type", "target", "risk_score", "risk_level", "verdict"]]
    st.dataframe(recent, hide_index=True, key="ov_recent", column_config={"risk_score": st.column_config.ProgressColumn("Risk", min_value=0, max_value=100, format="%d")})
    if st.button("Demo nümunələrini əlavə et"):
        run_demo()
        st.rerun()


# --------------------------------------------------------------------------- #
# Page 2: Universal file scanner
# --------------------------------------------------------------------------- #
def page_files() -> None:
    hero("Fayl Analizi", "Faylları sürüşdürüb buraxın. Fayllar yalnız mətn kimi oxunur: açılmır, render olunmur, icra edilmir.", "📁")
    left, right = st.columns([3, 2])
    with left:
        files = st.file_uploader("Faylları bura sürüşdürün və ya seçin", type=[e.lstrip(".") for e in SUPPORTED_EXTENSIONS], accept_multiple_files=True, key="file_up")
        if st.button("Analizə başla", type="primary", disabled=not files, key="file_go"):
            out = []
            with st.spinner("Statik analiz aparılır..."):
                for f in files:
                    try:
                        res = analyze_upload(f.name, f.getvalue()).to_dict()
                        record_scan(res, "file")
                        out.append({"name": f.name, "result": res})
                    except Exception as exc:
                        out.append({"name": f.name, "error": safe_error(exc)})
            st.session_state.file_results = out
    with right:
        card("Dəstəklənən formatlar", "<ul><li><b>PDF</b>: URL, JavaScript, OpenAction/Launch, embedded fayl, annotasiya, metadata</li>"
             "<li><b>DOCX</b>: hyperlink, xarici əlaqə, makro, embedded obyekt</li><li><b>XLSX</b>: formulalar, gizli vərəqlər, xarici linklər</li>"
             "<li><b>HTML</b>: JS, gizli elementlər, iframe, parol formaları, redirect</li><li><b>EML / TXT</b>: e-poçt analizi</li>"
             f"<li><b>PNG / JPG</b>: QR kod</li></ul><p>Maksimum ölçü: {MAX_UPLOAD_BYTES // (1024 * 1024)} MB. Format imzası yoxlanılır.</p>")
    results = st.session_state.file_results
    if not results:
        return
    ok = [r for r in results if "result" in r]
    if ok:
        st.markdown("##### Xülasə")
        df = pd.DataFrame([{"Fayl": r["name"], "Növ": r["result"]["scan_type"], "Risk Score": r["result"]["score"], "Səviyyə": r["result"]["level"], "Nəticə": r["result"]["verdict"]} for r in ok])
        st.dataframe(df, hide_index=True, key="file_sum", column_config={"Risk Score": st.column_config.ProgressColumn("Risk Score", min_value=0, max_value=100, format="%d")})
    for n, r in enumerate(results):
        if "error" in r:
            st.warning(f"**{r['name']}** analiz edilə bilmədi: {r['error']}")
            continue
        with st.expander(f"{r['name']}  ·  {r['result']['level']}  ·  {r['result']['score']}/100", expanded=(n == 0)):
            render_result(r["result"], f"file{n}")


# --------------------------------------------------------------------------- #
# Page 3: QR analyzer
# --------------------------------------------------------------------------- #
def page_qr() -> None:
    hero("QR Code Scanner", "QR şəkli yüklənir, OpenCV ilə oxunur. Çıxarılan link analiz edilir, lakin heç vaxt avtomatik açılmır.", "🔳")
    up = st.file_uploader("QR kod şəkli (PNG, JPG, JPEG)", type=["png", "jpg", "jpeg"], key="qr_up")
    if st.button("QR kodu analiz et", type="primary", disabled=up is None, key="qr_go"):
        data = up.getvalue()
        try:
            res = analyze_qr(data, up.name).to_dict()
            record_scan(res, "file")
            st.session_state.qr_state = {"img": draw_overlay(data, res["details"]["qr"]["points"]), "res": res}
        except Exception as exc:
            st.session_state.qr_state = {"error": safe_error(exc)}
    s = st.session_state.qr_state
    if not s:
        return
    if "error" in s:
        st.warning(s["error"])
        return
    res = s["res"]
    qr = res["details"]["qr"]
    a, b = st.columns([2, 3])
    with a:
        st.image(s["img"], caption="Aşkarlanan QR kod işarələnib", width=300)
    with b:
        st.markdown(f'<div class="pl-card"><h4>Dekod edilmiş məzmun</h4><p>Məzmun tipi: <b>{esc(qr["content_type"])}</b>'
                    f' · tapılan kod sayı: {qr["codes_found"]}</p><div class="pl-code">{esc(qr["decoded"])}</div>'
                    '<p style="margin-top:.6rem;font-size:.82rem">Bu məzmun mətn kimi göstərilir. Link açılmayıb və klikləmək olmaz.</p></div>', unsafe_allow_html=True)
        st.markdown(level_badge(res["level"]) + f' <span class="pl-verdict">&nbsp;{esc(res["verdict"])}</span>', unsafe_allow_html=True)
    render_result(res, "qr")


# --------------------------------------------------------------------------- #
# Page 4: URL analyzer
# --------------------------------------------------------------------------- #
def page_url() -> None:
    hero("URL Threat Analysis", "Linki yapışdırın. URL yalnız mətn kimi təhlil edilir; şəbəkəyə sorğu göndərilmir.", "🔗")
    c1, c2 = st.columns([5, 1])
    url = c1.text_input("URL", placeholder="https://example.com/login", label_visibility="collapsed", key="url_in", max_chars=4096)
    go_ = c2.button("Analiz et", type="primary", key="url_go")
    with st.expander("Test üçün zərərsiz nümunə URL-lər"):
        st.code("\n".join(SAMPLE_URLS), language="text")
    if go_:
        try:
            res = analyze_url(url, explain=True).to_dict()
            record_scan(res, "url")
            st.session_state.url_state = {"res": res}
        except Exception as exc:
            st.session_state.url_state = {"error": safe_error(exc)}
    s = st.session_state.url_state
    if not s:
        return
    if "error" in s:
        st.error(s["error"])
        return
    res = s["res"]
    p = res["details"]["parsed"]
    st.markdown(f'<div class="pl-card"><h4>URL tərkibi</h4><div class="pl-code">{esc(res["target"])}</div>'
                f'<p style="margin-top:.6rem">Scheme: <b>{esc(p["scheme"])}</b> · Host: <b>{esc(p["host"])}</b> · Registered domain: <b>{esc(p["registered_domain"])}</b>'
                f' · IP host: <b>{"bəli" if p["is_ip"] else "xeyr"}</b></p></div>', unsafe_allow_html=True)
    render_result(res, "url")


# --------------------------------------------------------------------------- #
# Page 5: Email analyzer
# --------------------------------------------------------------------------- #
def run_email(content, name: str) -> None:
    try:
        res = analyze_email(content, name).to_dict()
        record_scan(res, "email")
        st.session_state.email_state = {"res": res}
    except Exception as exc:
        st.session_state.email_state = {"error": safe_error(exc)}


def page_email() -> None:
    hero("Email Security", "E-poçt mətnini yapışdırın və ya .eml faylı yükləyin. Əlavələr açılmır, yalnız adları yoxlanılır.", "✉️")
    t1, t2 = st.tabs(["Mətn yapışdır", "EML / TXT yüklə"])
    with t1:
        txt = st.text_area("E-poçt mətni (başlıqlarla və ya başlıqsız)", height=220, max_chars=200_000, key="mail_txt")
        if st.button("E-poçtu analiz et", type="primary", key="mail_go1"):
            if txt.strip():
                run_email(txt, "Pasted email")
            else:
                st.session_state.email_state = {"error": "E-poçt mətni boşdur. Mətni yapışdırın və yenidən cəhd edin."}
    with t2:
        up = st.file_uploader("EML və ya TXT", type=["eml", "txt"], key="mail_up")
        if st.button("Faylı analiz et", type="primary", disabled=up is None, key="mail_go2"):
            try:
                validate_upload(up.name, up.getvalue(), {".eml", ".txt"})
                run_email(up.getvalue(), up.name)
            except ValidationError as exc:
                st.session_state.email_state = {"error": str(exc)}
    s = st.session_state.email_state
    if not s:
        return
    if "error" in s:
        st.warning(s["error"])
        return
    res = s["res"]
    d = res["details"]
    if d.get("headers"):
        hd = d["headers"]
        st.markdown('<div class="pl-card"><h4>Başlıq müşahidələri</h4>' + "".join(
            f'<div class="pl-side-row" style="color:#c6cfe3"><span style="color:#8fa0bd">{esc(k)}</span><span>{esc(v or "-")}</span></div>' for k, v in
            [("From", hd["from"]), ("Reply-To", hd["reply_to"]), ("Return-Path", hd["return_path"]), ("Subject", hd["subject"]), ("Date", hd["date"])]) + "</div>", unsafe_allow_html=True)
        obs = d.get("authentication_header_observations")
        if obs:
            st.markdown("**Başlıqlarda göstərilən autentifikasiya nəticələri**")
            st.dataframe(pd.DataFrame(obs), hide_index=True, key="mail_auth")
        note("SPF, DKIM və DMARC üçün yuxarıdakılar yalnız qəbul edən serverin başlıqda yazdığı dəyərlərdir. PhishLab AI bunları özü yoxlamır və başlıqlar saxtalaşdırıla bilər."
             if obs else "Autentifikasiya başlıqları tapılmadı; SPF/DKIM/DMARC statusu naməlumdur. Yapışdırılmış mətndə başlıqlar olmaya bilər.")
    else:
        note("Mətndə e-poçt başlıqları tapılmadı, ona görə göndərən və autentifikasiya yoxlamaları aparılmadı. Yalnız məzmun və linklər analiz edildi.")
    if d.get("attachments"):
        st.markdown("**Əlavələr (açılmayıb):** " + ", ".join(f"`{a}`" for a in d["attachments"]))
    render_result(res, "mail")


# --------------------------------------------------------------------------- #
# Page 6: Batch analysis
# --------------------------------------------------------------------------- #
def page_batch() -> None:
    hero("Batch Analysis", "Çoxlu URL-i CSV ilə analiz edin: fərdi nəticələr, xülasə statistikası və CSV ixracı.", "🗂️")
    up = st.file_uploader("CSV faylı ('url' sütunu və ya tək sütun)", type=["csv"], key="batch_up")
    if st.button("Toplu analizə başla", type="primary", disabled=up is None, key="batch_go"):
        try:
            data = up.getvalue()
            validate_upload(up.name, data, {".csv"})
            urls = read_batch_csv(data)
            truncated = len(urls) > MAX_BATCH_URLS
            urls = urls[:MAX_BATCH_URLS]
            rows, bar = [], st.progress(0.0, text="Analiz gedir...")
            for i, u in enumerate(urls, 1):
                try:
                    r = analyze_url(u, scan_type="Batch URL").to_dict()
                    record_scan(r, "url")
                    ml = r["ml"] or {}
                    rows.append({"URL": u, "Risk Score": r["score"], "Risk Level": r["level"], "Rule Score": r["details"]["rule_score"],
                                 "ML Class": ml.get("label", "n/a"), "ML Phishing Probability": ml.get("phishing_probability", None),
                                 "Indicators": "; ".join(x["name"] for x in r["indicators"] if x["weight"] > 0)})
                except ValueError as exc:
                    rows.append({"URL": u, "Risk Score": None, "Risk Level": "INVALID", "Rule Score": None, "ML Class": "n/a", "ML Phishing Probability": None, "Indicators": str(exc)})
                if i % 20 == 0 or i == len(urls):
                    bar.progress(i / len(urls), text=f"{i}/{len(urls)}")
            bar.empty()
            st.session_state.batch_state = {"df": pd.DataFrame(rows), "truncated": truncated}
        except Exception as exc:
            st.session_state.batch_state = {"error": safe_error(exc) if isinstance(exc, (ValidationError, ValueError)) else f"The CSV could not be read ({type(exc).__name__}). Check the format."}
    s = st.session_state.batch_state
    if not s:
        return
    if "error" in s:
        st.error(s["error"])
        return
    df = s["df"]
    valid = df[df["Risk Level"] != "INVALID"]
    if s["truncated"]:
        st.warning(f"Yalnız ilk {MAX_BATCH_URLS} URL analiz edildi.")
    c = st.columns(4)
    with c[0]: stat_card("Cəmi URL", len(df), f"{len(df) - len(valid)} etibarsız", T.CYAN)
    with c[1]: stat_card("Orta risk balı", f'{valid["Risk Score"].mean():.1f}' if len(valid) else "-", "yalnız etibarlı URL-lər", T.BLUE)
    with c[2]: stat_card("HIGH / CRITICAL", int(valid["Risk Level"].isin([HIGH, CRITICAL]).sum()), "", T.RED)
    with c[3]: stat_card("LOW", int((valid["Risk Level"] == LOW).sum()), "", T.GREEN)
    st.write("")
    if len(valid):
        a, b = st.columns(2)
        fig = px.histogram(valid, x="Risk Score", nbins=20, title="Risk balının paylanması", color_discrete_sequence=[T.CYAN])
        with a: show_fig(style_fig(fig, 300), "bt_hist")
        cnt = valid["Risk Level"].value_counts().reindex(LEVEL_ORDER).fillna(0)
        fig = go.Figure(go.Bar(x=list(cnt.index), y=list(cnt.values), marker_color=[T.LEVEL_COLORS[l] for l in cnt.index]))
        fig.update_layout(title="Təhlükə səviyyələri")
        with b: show_fig(style_fig(fig, 300), "bt_levels")
    st.dataframe(df, hide_index=True, key="bt_table", column_config={"Risk Score": st.column_config.ProgressColumn("Risk Score", min_value=0, max_value=100, format="%d"),
                                                                       "ML Phishing Probability": st.column_config.NumberColumn(format="%.3f")})
    st.download_button("Nəticələri CSV kimi yüklə", dataframe_to_csv(df), file_name="phishlab_batch_results.csv", mime="text/csv", key="bt_dl")


# --------------------------------------------------------------------------- #
# Page 7: History and reports
# --------------------------------------------------------------------------- #
def page_history() -> None:
    hero("Scan History", "Bu sessiyada edilən bütün skanlar. Yüklənmiş faylların məzmunu saxlanılmır, yalnız indikatorlar qeyd olunur.", "🕘")
    h = st.session_state.history
    if not h:
        card("Tarixçə boşdur", "<p>Hələ heç nə skan edilməyib. Digər bölmələrdən birini istifadə edin.</p>")
        return
    f1, f2, f3 = st.columns([2, 2, 2])
    q = f1.text_input("Axtarış (ad, indikator)", key="h_q")
    lv = f2.multiselect("Təhlükə səviyyəsi", LEVEL_ORDER, key="h_lv")
    ty = f3.multiselect("Skan növü", sorted({r["scan_type"] for r in h}), key="h_ty")
    sel = [r for r in h if (not lv or r["risk_level"] in lv) and (not ty or r["scan_type"] in ty)
           and (not q or q.lower() in r["target"].lower() or any(q.lower() in i["name"].lower() for i in r["indicators"]))]
    st.caption(f"{len(sel)} / {len(h)} qeyd göstərilir")
    df = history_to_dataframe(sel[::-1])
    st.dataframe(df, hide_index=True, key="h_table", column_config={"risk_score": st.column_config.ProgressColumn("risk_score", min_value=0, max_value=100, format="%d")})
    d1, d2, d3 = st.columns([1, 1, 4])
    d1.download_button("CSV", history_to_csv(sel), "phishlab_history.csv", "text/csv", key="h_csv")
    d2.download_button("JSON", history_to_json(sel), "phishlab_history.json", "application/json", key="h_json")
    if sel:
        pick = st.selectbox("Qeydin detalları", [r["scan_id"] for r in sel[::-1]], key="h_pick")
        rec = next(r for r in sel if r["scan_id"] == pick)
        st.markdown(f'**{esc(rec["target"])}** · {esc(rec["scan_type"])} · {rec["timestamp"]}  ' + level_badge(rec["risk_level"]) + f' · {rec["risk_score"]}/100', unsafe_allow_html=True)
        indicator_list(rec["indicators"])
    if st.button("Tarixçəni təmizlə", key="h_clear"):
        st.session_state.history = []
        st.rerun()
    st.caption(DISCLAIMER)


PAGE_FUNCS = {"overview": page_overview, "files": page_files, "qr": page_qr, "url": page_url, "email": page_email, "batch": page_batch, "history": page_history}
PAGE_FUNCS[sidebar()]()
