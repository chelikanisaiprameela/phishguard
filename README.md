# PhishGuard V2

Beginner-friendly defensive URL scanner with terminal and Flask interfaces.

## Features
- Fetches page title and detects static HTML password/login inputs.
- Normalizes `0 -> o`, `1 -> l`, `3 -> e`, `@ -> a`, `$ -> s` and uses Levenshtein distance against seven major brands.
- Uses Google Safe Browsing when `GOOGLE_SAFE_BROWSING_API_KEY` is set; otherwise attempts the OpenPhish public feed. If unavailable, reports `Not Configured - Using local rules only`.
- WHOIS domain creation date; domains under 183 days add 30 points.
- Validates TLS certificates. HTTPS alone is not proof of safety.
- Expands bit.ly, tinyurl.com, t.co, goo.gl and is.gd before scoring destination.
- SAFE / SUSPICIOUS / DANGER Flask dashboard and terminal output.

## Install
Create and activate a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Windows PowerShell activation:
```powershell
.venv\Scripts\Activate.ps1
```

## Run terminal
```bash
python app.py
```
Type `quit` to exit.

## Run web version
```bash
python app.py --web
```
Open `http://127.0.0.1:5000`.

## Optional Google Safe Browsing API
Set the API key as an environment variable; do not hard-code or commit it.

Linux / Chromebook:
```bash
export GOOGLE_SAFE_BROWSING_API_KEY="YOUR_API_KEY"
python app.py --web
```
Windows PowerShell:
```powershell
$env:GOOGLE_SAFE_BROWSING_API_KEY="YOUR_API_KEY"
python app.py --web
```

Without a key, the app attempts OpenPhish. If the feed cannot be reached, it explicitly says no database check completed.

## Score
Typosquatting +45; password field +10 (or +25 with typo signal); domain under 183 days +30; database match +70; invalid TLS +15; HTTP +10; suspicious URL words up to +20.
SAFE 0-24, SUSPICIOUS 25-59, DANGER 60-100.
SAFE wording: **Looks Safe - But always be careful**.

## Limitations and safe use
WHOIS and feeds can be unavailable or incomplete. A no-match is not proof of safety. Static HTML inspection may miss JavaScript-generated forms. A password field alone does not prove phishing. URL fetching checks public DNS/IP destinations and redirects, enables TLS verification and limits time/response size; this reduces SSRF exposure but is not a production isolation boundary. Only scan URLs you are authorized to inspect. Keep Flask on localhost; do not expose this URL-fetching service publicly.
