# PhishLab AI
### Multi-Format Intelligent Threat Detection Platform

PhishLab AI is a local web application that statically analyses PDF, DOCX, XLSX and HTML files, QR code images, URLs and email messages for phishing and other suspicious indicators. Every analyzer returns the same structure: a 0–100 risk score, a risk level, explained indicators and recommended actions.

It was built as a university project for *Computer Networks and Cybersecurity*. It is an **educational security assessment tool**, not a certified antivirus and not an enterprise malware sandbox.

The interface is primarily in Azerbaijani, with common cybersecurity terms kept in English.

## Objectives

- Demonstrate safe static analysis of common phishing carriers (documents, pages, links, QR codes, emails).
- Combine transparent rule-based scoring with an optional machine-learning classifier.
- Explain every result: which rules fired, why, and what to do.
- Follow secure-development practices inside a security tool.

## Features

| Page | What it does |
|---|---|
| Ümumi İcmal (Overview) | Session statistics, threat and file-type charts, activity timeline, system status, demo mode |
| Fayl Analizi (File Analysis) | Drag-and-drop scanner for PDF, DOCX, XLSX, HTML, EML/TXT and QR images, with per-format analyzers |
| QR Code Scanner | OpenCV detection and decoding, content-type detection, decoded URLs analysed but never visited |
| URL Threat Analysis | 21 URL features, rule-based score, optional Random Forest, hybrid score, SHAP chart |
| Email Security | Pasted text or `.eml`: sender/Reply-To checks, language patterns, attachments (names only), embedded links |
| Batch Analysis | CSV of URLs, per-URL results, statistics, charts, sanitised CSV export |
| Scan History | Searchable/filterable session history, CSV and JSON reports |

What each file analyzer inspects:

- **PDF**: URLs and link annotations, JavaScript, OpenAction/AA, Launch, embedded files, form-submit and rich-media actions, obfuscated names, metadata, text patterns.
- **DOCX**: hyperlinks, external relationships, remote templates, OLE links, VBA projects, embedded objects, ActiveX, DDE and include fields.
- **XLSX**: hyperlinks, external workbook links, suspicious formulas (`WEBSERVICE`, `EXEC`, DDE-style, external references), hidden and very-hidden sheets, macro sheets, embedded objects.
- **HTML**: obfuscated or redirecting JavaScript, hidden elements, iframes, password forms, form targets, meta refresh, link-text mismatch, external resources. Pages are parsed as text and never rendered.
- **Email**: display-name and Reply-To mismatches, look-alike domains, urgency / credential / payment language (English, Azerbaijani, Russian), risky attachment names, link-text mismatch.

## How scoring works

Each indicator has a weight. Weights are combined with diminishing returns: `score = 100 × (1 − Π(1 − wᵢ/100))`. A single indicator is capped at 60, so **no single signal can produce CRITICAL**. Level thresholds default to 0–24 Low, 25–49 Medium, 50–74 High, 75–100 Critical and can be changed in the sidebar (*Risk hədləri*) or with `core.risk_engine.set_thresholds`.

Wording is deliberately cautious: "No significant indicators detected", "Suspicious indicators detected", "Potentially malicious".

### Hybrid URL detection

- **Rule-based risk score**: transparent weighted rules (always available).
- **ML classification**: label from a Random Forest you train yourself.
- **ML class probability**: the model's P(phishing). It is a model output on its training distribution, not a guarantee of real-world safety.
- **Final score** when a model exists: `0.6 × rule score + 0.4 × (ML probability × 100)`. The weights are defined in `core/predictor.py`.

Without a trained model the app runs in rule-based mode and shows "Not available" for ML fields. Nothing is invented. SHAP charts appear only when a valid model exists.

## Technology

Python 3.11+, Streamlit, Pandas, NumPy, scikit-learn (Random Forest), Joblib, SHAP, Plotly, pypdf, python-docx, openpyxl, BeautifulSoup4, the standard `email` library, OpenCV (headless build) and Pillow.

## Project structure

```
PhishLab-AI/
├── app.py                  Streamlit entry point (7 pages, sidebar)
├── train_model.py          Train the URL Random Forest from your CSV
├── generate_samples.py     Create harmless educational test files in ./samples
├── requirements.txt
├── .streamlit/config.toml  Dark theme, 15 MB upload limit
├── analyzers/              pdf, docx, xlsx, html, qr, url, email analyzers + dispatcher
├── core/                   risk_engine, feature_extractor, predictor, report_generator,
│                           patterns, utils (validation, zip limits), batch (CSV parsing)
├── ui/                     theme (CSS, colours) and reusable components
├── models/                 trained model + metadata (created by train_model.py)
├── data/                   put your labelled dataset here
├── assets/logo.svg
└── tests/                  pytest suite
```

## Installation (Windows PowerShell)

```powershell
cd PhishLab-AI
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
streamlit run app.py
```

If PowerShell blocks the activation script, run this once in the same window and activate again:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

Use Python 3.11 or newer (`python --version`). No database, cloud service or API key is needed. Streamlit opens `http://localhost:8501`. The first load of the Google font needs internet; without it the UI falls back to system fonts.

## Demo and sample files

- **Demo mode**: on the Overview page click *Demo rejimini başlat*. It generates harmless samples in memory and runs the **real analyzers** on them.
- **Sample files on disk**: `python generate_samples.py` writes test files into `samples/` (normal PDF, PDF with a test URL and a harmless JavaScript alert, DOCX with a hyperlink, XLSX with external-link-like formulas and a hidden sheet, HTML with suspicious-looking patterns, QR code, phishing-style email). They use reserved `.test` / documentation addresses and contain **no real malware**.

## Training the ML model

1. Obtain a real labelled dataset of phishing and legitimate URLs (a CSV you are allowed to use). PhishLab AI does not ship one and does not invent one.
2. Place it in `data/`, for example `data/urls.csv`:

   ```csv
   url,label
   https://www.wikipedia.org/,0
   http://secure-login.example-bank.xyz/verify,1
   ```
3. Train:

   ```powershell
   python train_model.py --csv data\urls.csv --url-col url --label-col label
   ```

   Labels `1, phishing, bad, malicious, yes, true` count as phishing; everything else is legitimate. Use `--positive` to change this. Run `python train_model.py --help` for all options.
4. The script prints accuracy, precision, recall, F1, ROC-AUC and the confusion matrix **computed on a held-out 20 % split of your data**, and saves `models/url_model.joblib` plus `models/url_model.meta.json`. Restart or refresh the app; the sidebar shows *ML model: aktiv*.

Model quality depends entirely on your dataset. Feature distributions differ between datasets (for example URLs with or without a scheme), so evaluate before relying on it.

## Security design

- Uploaded files are **never executed, rendered or opened**. Macros, scripts and embedded objects are only detected. URLs (including decoded QR content) are analysed as strings and **never visited**.
- No uploaded content is sent to any external service. No API keys.
- Extension, size (15 MB) and file-signature checks. Office files are inspected with ZIP limits (entry count, total size, compression ratio, path traversal).
- XML relationships are read with regular expressions instead of an XML parser, avoiding XML entity attacks.
- All dynamic text in the UI is HTML-escaped. CSV exports neutralise spreadsheet formula injection.
- History keeps indicators only, never file contents, and lives in the browser session.
- ML models are loaded only from `models/`, only if their SHA-256 matches the metadata file, and only if they are a Random Forest. `joblib` uses pickle, so **only use models you trained yourself**. The hash check catches corruption and accidental swaps, not an attacker who can edit both files.

## Limitations

- Static analysis only. Heavily obfuscated, encrypted or novel threats can be missed, and benign files can be flagged. Indicators are signals, not proof.
- No reputation lookups, DNS, WHOIS, redirect following or sandbox execution, by design.
- Domain parsing uses a small built-in list of two-level suffixes, not the full public-suffix list.
- SPF, DKIM and DMARC are **not verified**. If the email contains `Authentication-Results` or `Received-SPF` headers, their stated values are shown as header observations, which a sender can forge. Pasted text usually has no headers, in which case no authentication claim is made.
- Rule weights are hand-chosen heuristics, not statistically calibrated.
- Scanned (image-only) PDFs and password-protected files cannot have their text inspected.

## Testing

```powershell
python -m pytest -q
```

The suite covers the risk engine, URL features and rules, every file analyzer (including corrupted, empty, oversized, wrong-signature and zip-bomb inputs), QR round trip, email header handling, CSV batch parsing and export sanitising, the training → prediction → SHAP path (on a tiny synthetic CSV, a plumbing test only) and a headless render of every Streamlit page.

## Example usage

1. Run `streamlit run app.py` and open **Ümumi İcmal**, then start demo mode.
2. In **URL Threat Analysis** paste `http://paypal.com.account-verify.example.test@203.0.113.7/login` and read which rules fired.
3. In **Fayl Analizi** upload files from `samples/`, open each result and compare the indicators.
4. In **Email Security** paste a suspicious email and review the sender checks, language findings and embedded links.
5. In **Scan History** filter by level and download the CSV/JSON report.
