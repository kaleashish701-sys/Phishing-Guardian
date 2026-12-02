import streamlit as st
import pandas as pd
import plotly.graph_objects as go
from datetime import datetime
from urllib.parse import urlparse
import ipaddress, re, json

from detector import analyze_url, analyze_message, combine_results

st.set_page_config(page_title="PhishingGuard | Threat Intelligence", page_icon="🛡️", layout="wide", initial_sidebar_state="expanded")

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=DM+Mono:wght@400;500&family=Manrope:wght@400;500;600;700;800&display=swap');
html, body, [class*="css"] { font-family: 'Manrope', sans-serif; }
.stApp { background: radial-gradient(circle at 75% 0%, #14263b 0%, #0a1220 38%, #080e18 100%); color: #e8f0fa; }
[data-testid="stSidebar"] { background: #0c1726; border-right: 1px solid #1d344a; }
.block-container { padding-top: 1.6rem; max-width: 1320px; }
.hero { padding: 26px 30px; border: 1px solid #24445c; border-radius: 20px; background: linear-gradient(120deg,rgba(15,42,62,.95),rgba(12,24,42,.92)); box-shadow: 0 15px 45px #0004; }
.eyebrow { color:#43e0c0; letter-spacing:2.5px; font-size:11px; font-weight:800; }
.hero h1 { font-size:36px; margin:8px 0 5px; color:#f3f8ff; letter-spacing:-1.2px; }
.hero p { color:#a8bed0; margin:0; font-size:14px; }
.metric { background:linear-gradient(145deg,#14283b,#101e30); border:1px solid #23425a; border-radius:16px; padding:17px 19px; min-height:112px; }
.metric .label { color:#91a9bd; font-size:12px; font-weight:700; letter-spacing:.8px; text-transform:uppercase; }
.metric .value { color:#f1f7ff; font-size:28px; font-weight:800; margin-top:8px; }
.metric .hint { color:#6e8ba2; font-size:11px; margin-top:1px; }
.panel { background:#101e2e; border:1px solid #213c53; border-radius:16px; padding:20px; }
.small-muted { color:#8fa7bb; font-size:12px; }
.tag { display:inline-block; padding:5px 10px; border-radius:20px; font-size:11px; font-weight:800; letter-spacing:.5px; }
.safe { color:#53e2b8; background:#123b37; border:1px solid #21665b; }
.warn { color:#ffc66d; background:#46351c; border:1px solid #80602b; }
.danger { color:#ff7f8e; background:#451f2b; border:1px solid #823748; }
div.stButton > button { border-radius:10px; border:1px solid #2bdec0; background:linear-gradient(90deg,#14a88f,#167eaa); color:white; font-weight:800; min-height:44px; }
div.stButton > button:hover { border-color:#75f5dc; color:white; }
.stTextArea textarea, .stTextInput input { background:#0b1725 !important; color:#eaf4ff !important; border:1px solid #2b465d !important; border-radius:10px !important; }
h2,h3 { color:#eaf4ff !important; }
[data-testid="stDataFrame"] { border:1px solid #203b52; border-radius:12px; }
hr { border-color:#20394e; }
</style>
""", unsafe_allow_html=True)

if "history" not in st.session_state: st.session_state.history = []

with st.sidebar:
    st.markdown("## 🛡️ PhishingGuard")
    st.caption("DEFENSIVE CYBERSECURITY TOOL")
    st.markdown("---")
    page = st.radio("WORKSPACE", ["Overview", "URL Scanner", "Message Scanner", "Scan History", "About & Safety"], label_visibility="visible")
    st.markdown("---")
    st.markdown("**SYSTEM STATUS**")
    st.markdown('<span class="tag safe">● LOCAL ANALYSIS ACTIVE</span>', unsafe_allow_html=True)
    st.caption("No URLs are opened. No messages are sent to external services.")
    st.markdown("---")
    st.caption("PhishingGuard v1.0 · Student Project")

def header(title, subtitle):
    st.markdown(f'<div class="hero"><div class="eyebrow">CYBER THREAT AWARENESS / PHISHING DEFENCE</div><h1>{title}</h1><p>{subtitle}</p></div>', unsafe_allow_html=True)

def result_card(result, title="Analysis result"):
    score = result["risk_score"]
    level = result["risk_level"]
    cls = "safe" if level == "Low" else ("warn" if level == "Medium" else "danger")
    st.markdown(f'<div class="panel"><div class="small-muted">{title.upper()}</div><h2 style="margin:8px 0 4px">{level.upper()} RISK <span class="tag {cls}">{score}/100</span></h2><div class="small-muted">{result["summary"]}</div></div>', unsafe_allow_html=True)
    st.progress(score/100)
    if result["findings"]:
        st.markdown("**Detected indicators**")
        for item in result["findings"]:
            st.markdown(f"- {item}")
    else:
        st.success("No obvious phishing indicators were detected by these checks.")

def save_history(kind, target, result):
    st.session_state.history.insert(0, {"Time":datetime.now().strftime("%Y-%m-%d %H:%M:%S"),"Type":kind,"Input":target[:100],"Risk":result["risk_level"],"Score":result["risk_score"]})
    st.session_state.history = st.session_state.history[:100]

if page == "Overview":
    header("See the threat before it sees you.", "A clear, student-friendly phishing risk checker for suspicious links and messages.")
    st.write("")
    c1,c2,c3 = st.columns(3)
    for col, lab, val, hint in [
        (c1,"ANALYSIS ENGINE","Rule-based","Transparent indicators"),
        (c2,"SCAN MODES","02","URLs + message text"),
        (c3,"DATA HANDLING","Local","No external URL visits")]:
        col.markdown(f'<div class="metric"><div class="label">{lab}</div><div class="value">{val}</div><div class="hint">{hint}</div></div>',unsafe_allow_html=True)
    st.write("")
    left,right=st.columns([1.2,1])
    with left:
        st.markdown("### What can PhishingGuard check?")
        st.markdown("""
        <div class="panel">
        <p>🔗 <b>Suspicious URLs</b><br><span class="small-muted">Looks for unusual URL structure, IP-based hosts, deceptive patterns, shorteners and other warning signs.</span></p>
        <hr><p>✉️ <b>Email / message text</b><br><span class="small-muted">Checks for urgency, credential requests, payment pressure, suspicious links and common social-engineering language.</span></p>
        <hr><p>📊 <b>Risk explanation</b><br><span class="small-muted">Shows a score, risk band and the indicators that influenced the result.</span></p>
        </div>""",unsafe_allow_html=True)
    with right:
        st.markdown("### Quick start")
        st.markdown('<div class="panel"><ol><li>Open URL Scanner or Message Scanner.</li><li>Paste a suspicious link or message.</li><li>Click Analyse.</li><li>Review the score and each warning.</li></ol><p class="small-muted">Try the built-in harmless sample to see the workflow.</p></div>',unsafe_allow_html=True)
        if st.button("Open URL Scanner",use_container_width=True):
            st.session_state["nav_to"]="URL Scanner"
            st.rerun()
    st.info("Important: This is an educational screening aid, not an antivirus or a guarantee that a link/message is safe.")

elif page == "URL Scanner":
    header("URL intelligence scanner", "Inspect a link's visible structure without visiting or opening the destination.")
    st.write("")
    sample = "http://secure-account-verification.example.com/login?continue=update-password"
    url = st.text_input("Paste a URL to inspect", placeholder="https://example.com/account", help="Enter the complete URL including http:// or https://.")
    a,b=st.columns([1,4])
    with a:
        if st.button("Use demo sample"): url=sample
    with b: st.caption("Privacy: analysis is performed locally by this app. The submitted URL is not fetched.")
    if st.button("Analyse URL",type="primary",use_container_width=True):
        result=analyze_url(url)
        if result["valid"]:
            result_card(result,"URL risk assessment")
            save_history("URL",url,result)
            with st.expander("Technical details"):
                st.json({"host":result["host"],"indicators":result["findings"],"method":"Transparent heuristic rules"})
        else: st.error(result["summary"])

elif page == "Message Scanner":
    header("Message & email scanner", "Check suspicious email, SMS or chat text for common social-engineering signals.")
    st.write("")
    demo = "URGENT: Your account will be suspended today. Verify your password immediately at http://secure-login.example.com. Failure to act may result in account closure."
    msg=st.text_area("Paste message content",height=190,placeholder="Paste the email or message text here...")
    if st.button("Load demo message"): msg=demo
    if st.button("Analyse message",type="primary",use_container_width=True):
        result=analyze_message(msg)
        if result["valid"]:
            result_card(result,"Message risk assessment")
            save_history("Message",msg,result)
        else: st.error(result["summary"])

elif page == "Scan History":
    header("Your scan history", "Recent analyses from this browser session.")
    if st.session_state.history:
        df=pd.DataFrame(st.session_state.history)
        st.dataframe(df,use_container_width=True,hide_index=True)
        st.download_button("Download history as CSV",df.to_csv(index=False).encode("utf-8"),"phishingguard_history.csv","text/csv")
        if st.button("Clear session history"):
            st.session_state.history=[]; st.rerun()
    else:
        st.info("No scans yet. Run a URL or message analysis to populate this page.")

elif page == "About & Safety":
    header("Transparent by design", "Understand what the scanner checks, what it cannot do, and how to use it responsibly.")
    st.markdown("### Detection approach")
    st.markdown("""
    PhishingGuard v1.0 uses a **rule-based heuristic scoring system**. Each detected indicator adds a weighted number of points, capped at 100. Scores are grouped into Low (0–29), Medium (30–59) and High (60–100).
    """)
    st.markdown("### Limitations")
    st.markdown("""
    - It does not visit URLs, inspect website content, or download files.
    - It does not use a trained machine-learning model or a live threat-intelligence feed.
    - A low score does not prove that a URL or message is safe.
    - New phishing campaigns may avoid the indicators used by this prototype.
    - Message analysis depends on the text supplied by the user.
    """)
    st.markdown("### Safe handling advice")
    st.warning("Never enter passwords, OTPs, banking details or recovery codes after following an unexpected link. Verify requests through the organisation's official app or a contact method you already trust.")
    st.markdown("### Project technology")
    st.write("Python · Streamlit · Pandas · Plotly · Regular Expressions · URL Parsing")
    st.caption("Academic prototype for cybersecurity awareness. Use only with content you are authorised to inspect.")
