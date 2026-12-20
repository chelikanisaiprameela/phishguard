
import os
import re
import ssl
import socket
import ipaddress
import argparse
from datetime import datetime, timezone
from urllib.parse import urlparse, urljoin

import requests
from bs4 import BeautifulSoup
from flask import Flask, request, render_template_string

try:
    import whois
except Exception:
    whois = None


# ---------------- CONFIGURATION ----------------

BRANDS = {
    "paypal": ["paypal.com"],
    "google": ["google.com"],
    "amazon": ["amazon.com"],
    "instagram": ["instagram.com"],
    "facebook": ["facebook.com"],
    "apple": ["apple.com"],
    "microsoft": ["microsoft.com"],
}

SHORT = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "is.gd",
    "cutt.ly",
    "shorturl.at",
    "ow.ly",
    "buff.ly",
}

FEED = (
    "https://raw.githubusercontent.com/"
    "openphish/public_feed/refs/heads/main/feed.txt"
)

TIMEOUT = 8
MAX_PAGE_SIZE = 1_500_000

S = requests.Session()
S.headers["User-Agent"] = "PhishGuard/2.0 defensive checker"

app = Flask(__name__)


# ---------------- URL VALIDATION ----------------

def normalize(raw):
    raw = (raw or "").strip()

    if not raw:
        raise ValueError("Enter a URL.")

    if len(raw) > 2048:
        raise ValueError("URL too long.")

    if not re.match(r"^https?://", raw, re.I):
        raw = "https://" + raw

    parsed = urlparse(raw)

    if (
        parsed.scheme not in ("http", "https")
        or not parsed.hostname
        or parsed.username
        or parsed.password
    ):
        raise ValueError(
            "Enter a valid HTTP/HTTPS URL without embedded credentials."
        )

    return raw


def public_host(host):
    try:
        addresses = [
            ipaddress.ip_address(host)
        ]
    except ValueError:
        try:
            addresses = [
                ipaddress.ip_address(item[4][0])
                for item in socket.getaddrinfo(
                    host,
                    None,
                    type=socket.SOCK_STREAM
                )
            ]
        except Exception:
            return False

    return bool(addresses) and all(
        address.is_global for address in addresses
    )


# ---------------- SAFE REQUESTS ----------------

def safe_get(url, stream=False):
    current = normalize(url)

    for _ in range(6):

        host = urlparse(current).hostname or ""

        if not public_host(host):
            raise ValueError(
                "Blocked non-public destination (SSRF protection)."
            )

        response = S.get(
            current,
            timeout=TIMEOUT,
            allow_redirects=False,
            stream=stream,
            verify=True
        )

        if response.is_redirect or response.is_permanent_redirect:
            location = response.headers.get("Location")
            response.close()

            if not location:
                raise requests.RequestException("Invalid redirect")

            current = normalize(urljoin(current, location))
            continue

        return response, current

    raise requests.RequestException("Too many redirects")


# ---------------- DOMAIN SIMILARITY ----------------

def distance(a, b):
    row = list(range(len(b) + 1))

    for i, x in enumerate(a, 1):
        new = [i]

        for j, y in enumerate(b, 1):
            new.append(
                min(
                    new[-1] + 1,
                    row[j] + 1,
                    row[j - 1] + (x != y)
                )
            )

        row = new

    return row[-1]


def official_brand_domain(host, official_domains):
    host = host.lower().removeprefix("www.")

    return any(
        host == official
        or host.endswith("." + official)
        for official in official_domains
    )


def brand_check(url):
    host = (urlparse(url).hostname or "").lower()
    full_url = url.lower()

    score = 0
    reasons = []

    normalized_host = host.removeprefix("www.")

    first_label = normalized_host.split(".")[0]

    first_label = first_label.translate(
        str.maketrans({
            "0": "o",
            "1": "l",
            "3": "e",
            "@": "a",
            "$": "s"
        })
    )

    for brand, official_domains in BRANDS.items():

        if official_brand_domain(host, official_domains):
            continue

        # Brand name appears in the hostname.
        if brand in normalized_host:
            score += 45
            reasons.append(
                f"Possible {brand.title()} brand impersonation: "
                "brand appears in a non-official domain"
            )
            continue

        # Similar-looking hostname.
        if (
            1 <= distance(first_label, brand) <= 2
            and abs(len(first_label) - len(brand)) <= 2
        ):
            score += 45
            reasons.append(
                f"Possible {brand.title()} typosquatting"
            )
            continue

        # Brand name appears in URL path or query.
        parsed = urlparse(url)
        other_parts = (
            parsed.path + " " + parsed.query
        ).lower()

        if re.search(
            r"(^|[^a-z0-9])" + re.escape(brand)
            + r"([^a-z0-9]|$)",
            other_parts
        ):
            score += 20
            reasons.append(
                f"{brand.title()} brand name appears in URL "
                "but domain is not official"
            )

    return min(score, 90), reasons


# ---------------- SHORT LINK EXPANSION ----------------

def expand(url):
    host = (
        urlparse(url).hostname or ""
    ).lower().removeprefix("www.")

    if host not in SHORT:
        return url, None

    try:
        response, destination = safe_get(url, stream=True)
        response.close()

        return destination, None

    except Exception:
        return url, "Could not expand short link"


# ---------------- PAGE CONTENT CHECK ----------------

def page_check(url):
    try:
        response, _ = safe_get(url, stream=True)

        try:
            if response.status_code >= 400:
                raise ValueError("Page unavailable")

            body = b""
            size = 0

            for chunk in response.iter_content(16384):
                size += len(chunk)

                if size > MAX_PAGE_SIZE:
                    break

                body += chunk

            content_type = response.headers.get(
                "Content-Type", ""
            ).lower()

            if (
                "html" not in content_type
                and b"<html" not in body[:1000].lower()
            ):
                raise ValueError("Not an HTML page")

            soup = BeautifulSoup(body, "html.parser")

            title = (
                soup.title.get_text(" ", strip=True)
                if soup.title
                else "No page title"
            )

            password_input = soup.find(
                "input",
                attrs={
                    "type": re.compile("^password$", re.I)
                }
            )

            asks_password = bool(password_input)

            if not asks_password:
                for form in soup.find_all("form"):
                    form_text = str(form).lower()

                    if (
                        "password" in form_text
                        or "passwd" in form_text
                    ):
                        asks_password = True
                        break

            return title[:180], asks_password

        finally:
            response.close()

    except Exception:
        return "Unavailable", None


# ---------------- THREAT DATABASE ----------------

def database(url):
    key = os.getenv(
        "GOOGLE_SAFE_BROWSING_API_KEY", ""
    ).strip()

    if key:
        try:
            payload = {
                "client": {
                    "clientId": "PhishGuard",
                    "clientVersion": "2.0"
                },
                "threatInfo": {
                    "threatTypes": [
                        "MALWARE",
                        "SOCIAL_ENGINEERING",
                        "UNWANTED_SOFTWARE",
                        "POTENTIALLY_HARMFUL_APPLICATION"
                    ],
                    "platformTypes": ["ANY_PLATFORM"],
                    "threatEntryTypes": ["URL"],
                    "threatEntries": [{"url": url}]
                }
            }

            response = S.post(
                "https://safebrowsing.googleapis.com/v4/"
                "threatMatches:find",
                params={"key": key},
                json=payload,
                timeout=TIMEOUT
            )

            response.raise_for_status()

            hit = bool(response.json().get("matches"))

            return (
                "Google Safe Browsing",
                hit,
                "Threat match found"
                if hit else "No threat match returned"
            )

        except Exception:
            return (
                "Google Safe Browsing",
                None,
                "Database request failed"
            )

    try:
        response = S.get(FEED, timeout=TIMEOUT)
        response.raise_for_status()

        feed_urls = {
            item.strip().lower()
            for item in response.text.splitlines()
        }

        hit = url.lower() in feed_urls

        return (
            "OpenPhish public feed",
            hit,
            "Threat match found"
            if hit else "No exact URL match"
        )

    except Exception:
        return (
            "Not Configured - Using local rules only",
            None,
            "Feed unavailable; no database check completed"
        )


# ---------------- DOMAIN AGE CHECK ----------------

def domain_age(host):
    if whois is None:
        return "Unavailable (python-whois not installed)", None

    try:
        info = whois.whois(host)
        creation_date = info.creation_date

        if isinstance(creation_date, list):
            creation_date = next(
                (item for item in creation_date if item),
                None
            )

        if not creation_date:
            return "Unknown", None

        if creation_date.tzinfo is None:
            creation_date = creation_date.replace(
                tzinfo=timezone.utc
            )

        days = (
            datetime.now(timezone.utc)
            - creation_date.astimezone(timezone.utc)
        ).days

        if days < 0:
            return "Unknown", None

        return (
            f"{days} days (created {creation_date.date()})",
            days
        )

    except Exception:
        return "Unavailable", None


# ---------------- SSL CHECK ----------------

def ssl_check(url):
    parsed = urlparse(url)

    if parsed.scheme != "https":
        return False, "Not using HTTPS"

    try:
        context = ssl.create_default_context()

        with socket.create_connection(
            (parsed.hostname, parsed.port or 443),
            timeout=TIMEOUT
        ) as connection:

            with context.wrap_socket(
                connection,
                server_hostname=parsed.hostname
            ):
                pass

        return True, "SSL Valid"

    except Exception:
        return False, "SSL Not Valid / Certificate Check Failed"


# ---------------- URL PATTERN CHECK ----------------

def pattern_check(url):
    score = 0
    reasons = []

    keywords = [
        "login",
        "verify",
        "secure",
        "account",
        "update",
        "password",
        "confirm",
        "wallet",
        "banking",
        "signin",
        "support"
    ]

    hits = [
        word for word in keywords
        if word in url.lower()
    ]

    if hits:
        score += min(20, 5 * len(hits))
        reasons.append(
            "Suspicious URL keywords: "
            + ", ".join(hits[:4])
        )

    if "@" in urlparse(url).netloc:
        score += 20
        reasons.append("URL contains @ symbol")

    if len(url) > 100:
        score += 10
        reasons.append("Unusually long URL")

    if re.search(
        r"\d+\.\d+\.\d+\.\d+",
        urlparse(url).hostname or ""
    ):
        score += 25
        reasons.append("URL uses an IP address")

    return score, reasons


# ---------------- MAIN SCANNER ----------------

def scan(raw):
    original = normalize(raw)

    final, expansion_warning = expand(original)

    parsed = urlparse(final)
    host = parsed.hostname or ""

    score = 0
    reasons = []

    if expansion_warning:
        reasons.append(expansion_warning)

    # URL patterns
    pattern_score, pattern_reasons = pattern_check(final)
    score += pattern_score
    reasons.extend(pattern_reasons)

    # Brand impersonation
    brand_score, brand_reasons = brand_check(final)
    score += brand_score
    reasons.extend(brand_reasons)

    # Page content
    title, asks_password = page_check(final)

    if asks_password is True:
        score += 25 if brand_score else 10
        reasons.append("Page asks for password")

    elif asks_password is None:
        reasons.append("Page content could not be inspected")

    # Threat database
    db, match, message = database(final)

    if match is True:
        score += 70
        reasons.append(
            f"Threat database match ({db})"
        )

    elif match is None:
        reasons.append(
            "Database check unavailable: " + message
        )

    # Domain age
    age, age_days = domain_age(host)

    if age_days is not None:

        if age_days < 30:
            score += 45
            reasons.append(
                "HIGH RISK: Domain created less than 30 days ago"
            )

        elif age_days < 183:
            score += 30
            reasons.append(
                "Domain is relatively new (less than 183 days)"
            )

    # SSL
    valid_ssl, tls = ssl_check(final)

    if not valid_ssl:
        score += 15
        reasons.append(tls)

    if parsed.scheme == "http":
        score += 10
        reasons.append("HTTP connection (not encrypted)")

    score = min(100, score)

    if score >= 60:
        level = "DANGER"
    elif score >= 25:
        level = "SUSPICIOUS"
    else:
        level = "SAFE"

    return {
        "original": original,
        "final": final,
        "short": original != final,
        "score": score,
        "level": level,
        "verdict": (
            "Looks Safe - But always be careful"
            if level == "SAFE" else level
        ),
        "title": title,
        "page": (
            "Page asks for password"
            if asks_password is True
            else "Could not fetch page"
            if asks_password is None
            else "No password field detected"
        ),
        "age": age,
        "tls": tls,
        "db": db + " — " + message,
        "reasons": reasons or [
            "No strong warning signs found."
        ],
        "note": (
            "HTTPS alone does NOT mean a website is safe. "
            "No automated scan can guarantee safety."
        )
    }


# ---------------- FLASK WEB INTERFACE ----------------

PAGE = r'''
<!doctype html>
<html>
<head>
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>PhishGuard V2</title>
<style>
body {
    background:#0b1220;
    color:#eaf0ff;
    font:16px Arial;
    max-width:850px;
    margin:35px auto;
    padding:15px;
}
.box {
    background:#17243a;
    padding:25px;
    border-radius:16px;
}
h1 { color:#8db7ff; }
input {
    padding:14px;
    width:68%;
    border-radius:8px;
    background:#0b1220;
    color:white;
    border:1px solid #567;
}
button {
    padding:14px;
    background:#3978e8;
    color:white;
    border:0;
    border-radius:8px;
}
.safe {
    border:2px solid #28b879;
    background:#123c2d;
}
.suspicious {
    border:2px solid #e3a83b;
    background:#493813;
}
.danger {
    border:2px solid #e45c6b;
    background:#4a1c25;
}
.result {
    padding:18px;
    border-radius:12px;
    margin-top:20px;
    overflow-wrap:anywhere;
}
.muted {
    color:#b8c6dc;
    font-size:13px;
}
</style>
</head>
<body>
<div class="box">
<h1>🛡️ PhishGuard V2</h1>
<p>Defensive URL and phishing-risk checker</p>

<form method="post">
<input name="url"
placeholder="https://example.com"
value="{{ entered }}" required>
<button>Scan URL</button>
</form>

{% if error %}
<div class="result danger">{{ error }}</div>
{% endif %}

{% if r %}
<div class="result {{ r.level|lower }}">
<h2>{{ r.level }} · {{ r.score }}/100</h2>
<h3>{{ r.verdict }}</h3>

<p><b>Original URL:</b> {{ r.original }}</p>

{% if r.short %}
<p><b>Short Link → Real Link:</b><br>
{{ r.original }} → {{ r.final }}</p>
{% endif %}

<p><b>Final URL:</b> {{ r.final }}</p>
<p><b>Page title:</b> {{ r.title }}</p>
<p><b>Page check:</b> {{ r.page }}</p>
<p><b>Domain age:</b> {{ r.age }}</p>
<p><b>SSL:</b> {{ r.tls }}</p>
<p><b>Database Check:</b> {{ r.db }}</p>

<b>Findings</b>
<ul>
{% for x in r.reasons %}
<li>{{ x }}</li>
{% endfor %}
</ul>

<p class="muted">{{ r.note }}</p>
</div>
{% endif %}

<p class="muted">
A low score is not a guarantee.
Never enter credentials on a site you do not trust.
</p>
</div>
</body>
</html>
'''


@app.route("/", methods=["GET", "POST"])
def home():
    result = None
    error = None
    entered = ""

    if request.method == "POST":
        entered = request.form.get("url", "")

        try:
            result = scan(entered)

        except ValueError as exc:
            error = str(exc)

        except Exception:
            error = (
                "Scan could not be completed. "
                "Please check the URL and try again."
            )

    return render_template_string(
        PAGE,
        r=result,
        error=error,
        entered=entered
    )


# ---------------- TERMINAL INTERFACE ----------------

def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--web",
        action="store_true"
    )

    parser.add_argument(
        "--port",
        type=int,
        default=5000
    )

    args = parser.parse_args()

    if args.web:
        print(
            "Open http://127.0.0.1:" + str(args.port)
        )

        app.run(
            host="127.0.0.1",
            port=args.port,
            debug=False
        )

    else:
        print("=" * 45)
        print("          PhishGuard V2")
        print("       Phishing URL Detector")
        print("=" * 45)
        print("Type 'quit' to exit.")

        while True:
            try:
                raw = input("\nEnter URL: ").strip()

            except (EOFError, KeyboardInterrupt):
                break

            if raw.lower() in ("quit", "exit", "q"):
                print("PhishGuard closed.")
                break

            try:
                result = scan(raw)

                print("\n" + "=" * 45)
                print("              SCAN RESULT")
                print("=" * 45)

                print("Status :", result["level"])
                print("Score  :", result["score"], "/100")
                print("Age    :", result["age"])
                print("SSL    :", result["tls"])

                print("URL    :", result["final"])
                print("Page   :", result["page"])

                print("\nFindings:")

                for reason in result["reasons"]:
                    print("-", reason)

                print("\n" + result["note"])
                print("=" * 45)

            except ValueError as exc:
                print("Invalid URL:", exc)

            except Exception as exc:
                print("Scan failed safely:", exc)


if __name__ == "__main__":
    main()
