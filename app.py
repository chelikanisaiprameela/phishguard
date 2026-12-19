import os, re, ssl, socket, ipaddress, argparse
from datetime import datetime, timezone
from urllib.parse import urlparse, urljoin
import requests
from bs4 import BeautifulSoup
from flask import Flask, request, render_template_string
try:
    import whois
except Exception:
    whois = None

BRANDS=("paypal","google","amazon","instagram","facebook","apple","microsoft")
SHORT={"bit.ly","tinyurl.com","t.co","goo.gl","is.gd"}
FEED="https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"
S=requests.Session()
S.headers["User-Agent"]="PhishGuard/2.0 defensive checker"
app=Flask(__name__)

def normalize(raw):
    raw=(raw or "").strip()
    if not raw: raise ValueError("Enter a URL.")
    if len(raw)>2048: raise ValueError("URL too long.")
    if not re.match(r"^https?://",raw,re.I): raw="https://"+raw
    p=urlparse(raw)
    if p.scheme not in ("http","https") or not p.hostname or p.username or p.password:
        raise ValueError("Enter a valid HTTP/HTTPS URL without embedded credentials.")
    return raw

def public_host(host):
    try: ips=[ipaddress.ip_address(host)]
    except ValueError:
        try: ips=[ipaddress.ip_address(x[4][0]) for x in socket.getaddrinfo(host,None,type=socket.SOCK_STREAM)]
        except Exception: return False
    return bool(ips) and all(x.is_global for x in ips)

def safe_get(url,stream=False):
    current=normalize(url)
    for _ in range(6):
        if not public_host(urlparse(current).hostname or ""):
            raise ValueError("Blocked non-public destination (SSRF protection).")
        r=S.get(current,timeout=8,allow_redirects=False,stream=stream,verify=True)
        if r.is_redirect or r.is_permanent_redirect:
            loc=r.headers.get("Location"); r.close()
            if not loc: raise requests.RequestException("Invalid redirect")
            current=normalize(urljoin(current,loc)); continue
        return r,current
    raise requests.RequestException("Too many redirects")

def distance(a,b):
    row=list(range(len(b)+1))
    for i,x in enumerate(a,1):
        new=[i]
        for j,y in enumerate(b,1): new.append(min(new[-1]+1,row[j]+1,row[j-1]+(x!=y)))
        row=new
    return row[-1]

def typo(host):
    h=host.lower().removeprefix("www.")
    label=h.split(".")[0].translate(str.maketrans({"0":"o","1":"l","3":"e","@":"a","$":"s"}))
    for brand in BRANDS:
        if h in (brand+".com","www."+brand+".com"): continue
        if brand in h or (1<=distance(label,brand)<=2 and abs(len(label)-len(brand))<=2): return brand
    return None

def expand(url):
    if (urlparse(url).hostname or "").lower().removeprefix("www.") not in SHORT: return url,None
    try:
        r,dest=safe_get(url,True); r.close(); return dest,None
    except Exception: return url,"Could not expand short link"

def page_check(url):
    try:
        r,_=safe_get(url,True)
        try:
            if r.status_code>=400: raise ValueError()
            body=b""; size=0
            for chunk in r.iter_content(16384):
                size+=len(chunk)
                if size>1500000: break
                body+=chunk
            if "html" not in r.headers.get("Content-Type","").lower() and b"<html" not in body[:1000].lower(): raise ValueError()
            soup=BeautifulSoup(body,"html.parser")
            title=soup.title.get_text(" ",strip=True) if soup.title else "No page title"
            asks=bool(soup.find("input",attrs={"type":re.compile("^password$",re.I)}))
            if not asks:
                asks=any("password" in " ".join(str(v) for v in f.attrs.values()).lower() for f in soup.find_all("form"))
            return title[:180],asks
        finally: r.close()
    except Exception: return "Unavailable",None

def database(url):
    key=os.getenv("GOOGLE_SAFE_BROWSING_API_KEY","").strip()
    if key:
        try:
            payload={"client":{"clientId":"PhishGuard","clientVersion":"2.0"},"threatInfo":{"threatTypes":["MALWARE","SOCIAL_ENGINEERING","UNWANTED_SOFTWARE","POTENTIALLY_HARMFUL_APPLICATION"],"platformTypes":["ANY_PLATFORM"],"threatEntryTypes":["URL"],"threatEntries":[{"url":url}]}}
            r=S.post("https://safebrowsing.googleapis.com/v4/threatMatches:find",params={"key":key},json=payload,timeout=8); r.raise_for_status()
            hit=bool(r.json().get("matches"))
            return "Google Safe Browsing",hit,"Threat match found" if hit else "No threat match returned"
        except Exception: return "Google Safe Browsing",None,"Database request failed"
    try:
        r=S.get(FEED,timeout=8); r.raise_for_status()
        hit=url.lower() in {x.strip().lower() for x in r.text.splitlines()}
        return "OpenPhish public feed",hit,"Threat match found" if hit else "No exact URL match"
    except Exception: return "Not Configured - Using local rules only",None,"Feed unavailable; no database check completed"

def domain_age(host):
    if whois is None: return "Unavailable (python-whois not installed)",None
    try:
        d=whois.whois(host).creation_date
        if isinstance(d,list): d=next((x for x in d if x),None)
        if not d: return "Unknown",None
        if d.tzinfo is None: d=d.replace(tzinfo=timezone.utc)
        days=(datetime.now(timezone.utc)-d.astimezone(timezone.utc)).days
        return f"{days} days (created {d.date()})",days<183 if days>=0 else None
    except Exception: return "Unavailable",None

def ssl_check(url):
    p=urlparse(url)
    if p.scheme!="https": return False,"Not using HTTPS"
    try:
        ctx=ssl.create_default_context()
        with socket.create_connection((p.hostname,p.port or 443),timeout=8) as sock:
            with ctx.wrap_socket(sock,server_hostname=p.hostname): pass
        return True,"SSL Valid"
    except Exception: return False,"SSL Not Valid / Certificate Check Failed"

def scan(raw):
    original=normalize(raw); final,_=expand(original); p=urlparse(final); host=p.hostname or ""
    score=0; reasons=[]
    hits=[w for w in ("login","verify","secure","account","update","password","confirm","wallet","banking","signin","support") if w in final.lower()]
    if hits: score+=min(20,5*len(hits)); reasons.append("Suspicious URL keywords: "+", ".join(hits[:4]))
    brand=typo(host)
    if brand: score+=45; reasons.append("HIGH DANGER - Possible Typosquatting ("+brand+")")
    title,asks=page_check(final)
    if asks is True: score+=25 if brand else 10; reasons.append("Page asks for password")
    db,match,msg=database(final)
    if match is True: score+=70; reasons.append("Threat database match ("+db+")")
    elif match is None: reasons.append("Database check unavailable: "+msg)
    age,new=domain_age(host)
    if new: score+=30; reasons.append("New Domain - Created Recently")
    valid,tls=ssl_check(final)
    if not valid: score+=15; reasons.append(tls)
    if p.scheme=="http": score+=10; reasons.append("HTTP connection (not encrypted)")
    score=min(100,score); level="DANGER" if score>=60 else "SUSPICIOUS" if score>=25 else "SAFE"
    return dict(original=original,final=final,short=original!=final,score=score,level=level,
      verdict="Looks Safe - But always be careful" if level=="SAFE" else level,title=title,
      page="Page asks for password" if asks is True else "Could not fetch page" if asks is None else "No password field detected",
      age=age,tls=tls,db=db+" — "+msg,reasons=reasons or ["No strong warning signs found."],
      note="HTTPS alone does NOT mean a website is safe. No automated scan can guarantee safety.")

PAGE=r'''<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"><title>PhishGuard V2</title>
<style>body{background:#0b1220;color:#eaf0ff;font:16px Arial;max-width:850px;margin:35px auto;padding:15px}.box{background:#17243a;padding:25px;border-radius:16px}h1{color:#8db7ff}input{padding:14px;width:68%;border-radius:8px;background:#0b1220;color:white;border:1px solid #567}button{padding:14px;background:#3978e8;color:white;border:0;border-radius:8px}.safe{border:2px solid #28b879;background:#123c2d}.suspicious{border:2px solid #e3a83b;background:#493813}.danger{border:2px solid #e45c6b;background:#4a1c25}.result{padding:18px;border-radius:12px;margin-top:20px;overflow-wrap:anywhere}.muted{color:#b8c6dc;font-size:13px}</style></head><body><div class="box"><h1>🛡️ PhishGuard V2</h1><p>Defensive URL and phishing-risk checker</p>
<form method="post"><input name="url" placeholder="https://example.com" value="{{ entered }}" required><button>Scan URL</button></form>
{% if error %}<div class="result danger">{{error}}</div>{% endif %}
{% if r %}<div class="result {{r.level|lower}}"><h2>{{r.level}} · {{r.score}}/100</h2><h3>{{r.verdict}}</h3>
<p><b>Original URL:</b> {{r.original}}</p>{% if r.short %}<p><b>Short Link → Real Link:</b><br>{{r.original}} → {{r.final}}</p>{% endif %}
<p><b>Final URL:</b> {{r.final}}</p><p><b>Page title:</b> {{r.title}}</p><p><b>Page check:</b> {{r.page}}</p><p><b>Domain age:</b> {{r.age}}</p><p><b>SSL:</b> {{r.tls}}</p><p><b>Database Check:</b> {{r.db}}</p><b>Findings</b><ul>{% for x in r.reasons %}<li>{{x}}</li>{% endfor %}</ul><p class="muted">{{r.note}}</p></div>{% endif %}
<p class="muted">A low score is not a guarantee. Never enter credentials on a site you do not trust.</p></div></body></html>'''

@app.route("/",methods=["GET","POST"])
def home():
    r=None; error=None; entered=""
    if request.method=="POST":
        entered=request.form.get("url","")
        try: r=scan(entered)
        except ValueError as e: error=str(e)
        except Exception: error="Scan could not be completed. Please check the URL and try again."
    return render_template_string(PAGE,r=r,error=error,entered=entered)

def main():
    parser=argparse.ArgumentParser(); parser.add_argument("--web",action="store_true"); parser.add_argument("--port",type=int,default=5000)
    args=parser.parse_args()
    if args.web:
        print("Open http://127.0.0.1:"+str(args.port)); app.run(host="127.0.0.1",port=args.port,debug=False)
    else:
        print("PhishGuard V2 terminal scanner. Type quit to exit.")
        while True:
            try: raw=input("URL: ").strip()
            except (EOFError,KeyboardInterrupt): break
            if raw.lower() in ("quit","exit","q"): break
            try:
                x=scan(raw); print("\\n",x["verdict"],x["score"],"/100")
                print("Original:",x["original"]); print("Final:",x["final"])
                for k in ("title","page","age","tls","db"): print(k.title()+":",x[k])
                for reason in x["reasons"]: print("-",reason)
                print(x["note"])
            except Exception as e: print("Scan failed safely:",e)
if __name__=="__main__": main()
