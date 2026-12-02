import re
from urllib.parse import urlparse
import ipaddress

URL_SHORTENERS = {"bit.ly","tinyurl.com","t.co","goo.gl","is.gd","ow.ly","buff.ly","cutt.ly"}
SUSPICIOUS_TERMS = {"login","verify","verification","secure","account","update","password","wallet","banking","signin","confirm","suspended","billing"}
URGENCY_TERMS = ["urgent","immediately","within 24 hours","today","act now","final warning","account will be suspended","limited time","failure to act"]
CREDENTIAL_TERMS = ["password","otp","one-time password","verification code","login details","bank details","card number","pin"]
PAYMENT_TERMS = ["payment","invoice","refund","gift card","wire transfer","crypto","bitcoin","fee"]

def _risk(score):
    score=max(0,min(100,int(score)))
    level="Low" if score<30 else ("Medium" if score<60 else "High")
    return score,level

def analyze_url(raw):
    raw=(raw or "").strip()
    if not raw:
        return {"valid":False,"summary":"Please enter a URL to analyse.","risk_score":0,"risk_level":"Low","findings":[],"host":""}
    candidate=raw if "://" in raw else "http://"+raw
    try:
        p=urlparse(candidate)
        host=(p.hostname or "").lower().strip(".")
        if not host or "." not in host:
            raise ValueError()
    except Exception:
        return {"valid":False,"summary":"That does not look like a valid hostname. Enter a complete URL such as https://example.com.","risk_score":0,"risk_level":"Low","findings":[],"host":""}
    findings=[]; score=0
    if p.scheme.lower() != "https":
        findings.append("The link does not use HTTPS encryption."); score+=15
    try:
        ipaddress.ip_address(host)
        findings.append("The destination uses a raw IP address instead of a normal domain name."); score+=25
    except ValueError: pass
    if "@" in p.netloc:
        findings.append("The URL contains an @ symbol, which can disguise the actual destination."); score+=20
    if host.startswith("xn--") or ".xn--" in host:
        findings.append("The domain contains punycode, which can be used in look-alike domain tricks."); score+=20
    if host in URL_SHORTENERS:
        findings.append("The link uses a URL-shortening service, hiding its final destination."); score+=15
    labels=host.split(".")
    if len(labels)>=5:
        findings.append("The hostname has an unusually large number of subdomains."); score+=10
    if len(host)>45:
        findings.append("The domain name is unusually long."); score+=10
    if p.port and p.port not in (80,443):
        findings.append("The URL uses a non-standard web port."); score+=10
    text=(host+" "+p.path+" "+p.query).lower()
    hits=sorted(t for t in SUSPICIOUS_TERMS if t in text)
    if hits:
        findings.append("The URL contains sensitive-action terms: "+", ".join(hits[:6])+"."); score+=min(25,5*len(hits))
    if re.search(r"%[0-9a-fA-F]{2}",raw):
        findings.append("The URL contains encoded characters; inspect the destination carefully."); score+=5
    score,level=_risk(score)
    summary={"Low":"No strong warning signs were identified by the basic checks.","Medium":"Some suspicious URL characteristics were identified. Verify the destination independently.","High":"Several warning signs were identified. Do not open the link unless independently verified."}[level]
    return {"valid":True,"summary":summary,"risk_score":score,"risk_level":level,"findings":findings,"host":host}

def analyze_message(message):
    text=(message or "").strip()
    if len(text)<10:
        return {"valid":False,"summary":"Paste a longer message (at least 10 characters) to analyse.","risk_score":0,"risk_level":"Low","findings":[]}
    low=text.lower(); findings=[]; score=0
    urgency=[x for x in URGENCY_TERMS if x in low]
    if urgency:
        findings.append("Pressure or urgency language detected: "+", ".join(urgency[:4])+"."); score+=min(25,8*len(urgency))
    creds=[x for x in CREDENTIAL_TERMS if x in low]
    if creds:
        findings.append("The message refers to sensitive credentials or financial information: "+", ".join(creds[:5])+"."); score+=min(30,10*len(creds))
    payments=[x for x in PAYMENT_TERMS if x in low]
    if payments:
        findings.append("Payment or money-related language detected: "+", ".join(payments[:5])+"."); score+=min(20,7*len(payments))
    urls=re.findall(r'https?://[^\s<>()]+|www\.[^\s<>()]+',text,flags=re.I)
    if urls:
        findings.append(f"The message contains {len(urls)} link(s). Treat unexpected links cautiously."); score+=10
        for u in urls[:3]:
            ur=analyze_url(u.rstrip(".,!?;:"))
            if ur["valid"] and ur["risk_score"]>=30:
                findings.append("At least one embedded link has suspicious URL characteristics."); score+=15; break
    if re.search(r"\b(click here|verify your account|confirm your identity|claim your prize)\b",low):
        findings.append("A common click-through or identity-verification phrase was detected."); score+=10
    score,level=_risk(score)
    summary={"Low":"Few common social-engineering indicators were found.","Medium":"The message contains some suspicious language or link indicators. Verify through an independent channel.","High":"The message contains multiple phishing-style indicators. Do not follow its links or share sensitive information."}[level]
    return {"valid":True,"summary":summary,"risk_score":score,"risk_level":level,"findings":findings}

def combine_results(url_result=None,message_result=None):
    vals=[x for x in (url_result,message_result) if x and x.get("valid")]
    if not vals: return None
    score,level=_risk(max(x["risk_score"] for x in vals))
    return {"risk_score":score,"risk_level":level}
