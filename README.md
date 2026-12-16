# CyberShield AI — Cyber Security Awareness & Threat Detection Platform

CyberShield AI is a full-stack cybersecurity awareness and heuristic threat inspection web application built with **HTML5, CSS3, JavaScript, Python Flask, and SQLite**. It helps everyday users identify phishing messages, deceptive URLs, Digital Arrest scams, and suspicious Android APK permissions, while providing localized emergency recovery guidance.

## Features

- **Modern SaaS Dashboard UI**: Dark navy/black glassmorphism design with neon blue/cyan/purple highlights, responsive layout, smooth animations, tooltips, toast notifications, and **Light / Dark mode toggle**.
- **AI-Powered Suspicious Message & URL Scanner**:
  - **Phishing Detection**: Fake account verification, suspension warnings, urgent calls to action, lottery/reward scams, OTP/password solicitation, bank impersonation, and fake delivery lures.
  - **Deceptive URL Inspection**: Static inspection (no links are ever opened) for URL shorteners, IP hosts, brand typosquatting/homoglyphs, `@` authority tricks, Punycode (`xn--`), risky TLDs, unusual subdomains, executable extensions (`.apk`, `.exe`), and unencrypted HTTP (while noting HTTPS alone does not prove safety).
  - **Digital Arrest Scam Detection**: Fake Police, CBI, ED, NCB, and TRAI impersonation, video-call interrogation coercion, screen-sharing demands, and money transfer threats.
  - **High-Risk Keyword Detection**: Weighted scoring across OTP/password/KYC/urgency triggers.
- **Weighted Risk Dashboard (0–100)**: Animated circular risk gauge (`0–24 LOW RISK`, `25–59 MEDIUM RISK`, `60–100 HIGH RISK`), module breakdown, copyable results, and **real PDF report downloads**.
- **Malicious Application Awareness & Static APK Inspector**: Computes SHA-256 hash, file size, ZIP integrity, and parses binary `AndroidManifest.xml` permissions safely without ever executing uploaded `.apk` files (includes a built-in educational Demo APK sample).
- **Privacy-Conscious Scan History (SQLite)**: Automatically masks email addresses, phone/account numbers, and OTP digits in stored previews; supports viewing details, downloading PDFs, deleting individual records, and clearing history.
- **Emergency Help & Official India Reporting**: Playbooks for clicked links, shared OTPs, suspicious apps, and digital arrest threats, plus **24/7 Cyber Crime Helpline `1930`** and direct link to **`https://cybercrime.gov.in`**.
- **Interactive Threat Modals, Safety Tips, Do's & Don'ts, FAQ, About, and Contact Form** backed by SQLite.

## Project Structure

```text
IDTL Project/
├── app.py                     # Flask application & REST API
├── requirements.txt           # Python dependencies (Flask, Werkzeug)
├── database.db                # SQLite database (auto-created on startup)
├── scanner/
│   ├── __init__.py
│   ├── engine.py              # Weighted risk aggregator & PII masking
│   ├── phishing.py            # Phishing detection rules
│   ├── url_analyzer.py        # Static deceptive URL analyzer
│   ├── digital_arrest.py      # Digital arrest scam detector
│   ├── keywords.py            # High-risk keyword rules
│   ├── apk_inspector.py       # Safe static APK & binary AXML parser
│   ├── pdf_report.py          # Zero-dependency PDF 1.4 generator
│   └── database.py            # SQLite persistence manager
├── templates/
│   └── index.html             # Responsive single-page dashboard
├── static/
│   ├── css/style.css          # Glassmorphism theme & light/dark styles
│   ├── js/script.js           # Frontend logic & API integration
│   └── images/logo.svg        # CyberShield AI shield logo
├── samples/
│   └── cybershield_demo_sample.apk  # Harmless educational test APK
├── uploads/                   # Temporary staging folder (auto-cleaned)
└── tests/
    └── test_cybershield.py    # Automated unit & API test suite
```

## How to Install & Run in VS Code

1. Open the project folder (`IDTL Project`) in **VS Code**.
2. Open the VS Code integrated terminal (`Ctrl + ~`).
3. *(Optional)* Create and activate a virtual environment:
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```
4. Install dependencies:
   ```powershell
   python -m pip install -r requirements.txt
   ```
5. Run the Flask server:
   ```powershell
   python app.py
   ```
6. Open your browser to: **http://127.0.0.1:5000**

## Running Tests

```powershell
python -m unittest discover -s tests -v
```
