import streamlit as st
import pandas as pd
import altair as alt
import time
import json
import sys
import os

# --------- Ensure Backend Modules are Accessible ----------
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from app.scanner.manager import PluginManager
from app.scanner.core import run_scan_sync
from openai import OpenAI

# --------- Config / secrets ----------
API_KEY = st.secrets.get("OPENAI_API_KEY", os.environ.get("OPENAI_API_KEY"))
client = OpenAI(api_key=API_KEY) if API_KEY else None

st.set_page_config(page_title="CyberSploit", layout="wide", initial_sidebar_state="expanded")

# --------- Session State ----------
if 'logged_in' not in st.session_state:
    st.session_state.logged_in = False
if 'current_page' not in st.session_state:
    st.session_state.current_page = "Dashboard"

# --------- Initialization ----------
@st.cache_resource
def get_plugin_manager():
    return PluginManager()

plugin_manager = get_plugin_manager()

# --------- Theme / CSS ----------
NEON_CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap');

:root {
    --bg-dark: #0b101c;
    --bg-card: #151b2b;
    --neon-green: #00ffa3;
    --neon-blue: #00d2ff;
    --text-primary: #e0e6ed;
    --text-secondary: #94a3b8;
    --border-color: #1e293b;
}

/* Animations */
@keyframes pulse-green {
    0% { box-shadow: 0 0 0 0 rgba(0, 255, 163, 0.4); }
    70% { box-shadow: 0 0 0 6px rgba(0, 255, 163, 0); }
    100% { box-shadow: 0 0 0 0 rgba(0, 255, 163, 0); }
}

@keyframes fadeIn {
    from { opacity: 0; transform: translateY(10px); }
    to { opacity: 1; transform: translateY(0); }
}

/* Global Reset */
.stApp {
    background-color: var(--bg-dark);
    font-family: 'Inter', sans-serif;
}

/* --- Login Screen --- */
.login-container {
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    height: 80vh;
    animation: fadeIn 0.8s ease-in-out;
}

.login-card {
    background: linear-gradient(145deg, #101522, #0d111b);
    padding: 40px;
    border-radius: 16px;
    box-shadow: 0 0 40px rgba(0, 255, 163, 0.05);
    border: 1px solid #1e293b;
    width: 400px;
    text-align: center;
}

.lock-icon {
    font-size: 48px;
    color: var(--neon-green);
    margin-bottom: 15px;
    text-shadow: 0 0 20px rgba(0, 255, 163, 0.4);
}

/* --- Modern Sidebar --- */
section[data-testid="stSidebar"] {
    background-color: #0e121b;
    border-right: 1px solid #1e293b;
}

.nav-header {
    font-family: 'JetBrains Mono', monospace;
    color: var(--neon-green);
    font-size: 20px;
    font-weight: 700;
    margin-bottom: 30px;
    display: flex;
    align-items: center;
    gap: 10px;
    padding-left: 10px;
}

/* Hide default radio buttons and style as nav links */
[data-testid="stSidebar"] [data-testid="stRadio"] label {
    background: transparent;
    padding: 10px 15px;
    border-radius: 8px;
    margin-bottom: 4px;
    border: 1px solid transparent;
    transition: all 0.2s ease;
    cursor: pointer;
    color: #94a3b8 !important;
    display: flex;
    align-items: center;
}

[data-testid="stSidebar"] [data-testid="stRadio"] label:hover {
    background: rgba(255, 255, 255, 0.03);
    color: #e0e6ed !important;
}

/* Highlight Selected (Checked) Option */
[data-testid="stSidebar"] [data-testid="stRadio"] label[data-checked="true"] {
    background: rgba(0, 255, 163, 0.08) !important;
    border: 1px solid rgba(0, 255, 163, 0.2) !important;
    color: #00ffa3 !important;
    box-shadow: 0 0 10px rgba(0, 255, 163, 0.1);
}

/* Hide the actual radio circle */
[data-testid="stSidebar"] [data-testid="stRadio"] div[role="radio"] {
    display: none;
}

/* --- Card Styling --- */
.cyber-card {
    background-color: var(--bg-card);
    border: 1px solid var(--border-color);
    border-radius: 12px;
    padding: 20px;
    margin-bottom: 20px;
    transition: all 0.3s ease;
    animation: fadeIn 0.5s ease-out;
}

.cyber-card:hover {
    border-color: rgba(0, 255, 163, 0.3);
    box-shadow: 0 0 20px rgba(0, 255, 163, 0.05);
}

/* --- Typography --- */
h1, h2, h3 {
    color: var(--text-primary) !important;
    font-family: 'Inter', sans-serif !important;
}

.metric-label {
    color: var(--text-secondary);
    font-size: 13px;
    font-weight: 500;
    text-transform: uppercase;
    letter-spacing: 0.5px;
}

.metric-value {
    color: var(--neon-green);
    font-family: 'JetBrains Mono', monospace;
    font-size: 28px;
    font-weight: 700;
    text-shadow: 0 0 10px rgba(0, 255, 163, 0.2);
}

/* --- Custom Table --- */
.cyber-table {
    width: 100%;
    border-collapse: collapse;
    font-family: 'Inter', sans-serif;
    font-size: 14px;
}

.cyber-table th {
    text-align: left;
    color: #94a3b8;
    font-weight: 600;
    padding: 12px;
    border-bottom: 1px solid #1e293b;
}

.cyber-table td {
    padding: 12px;
    color: #e0e6ed;
    border-bottom: 1px solid rgba(255,255,255,0.03);
}

.cyber-table tr:last-child td {
    border-bottom: none;
}

.status-completed { color: #00ffa3; }
.status-failed { color: #ff5c57; }

/* --- Inputs & Buttons --- */
.stTextInput input {
    background-color: #0b101c !important;
    color: var(--text-primary) !important;
    border: 1px solid #334155 !important;
    border-radius: 8px !important;
}

.stTextInput input:focus {
    border-color: var(--neon-green) !important;
    box-shadow: 0 0 10px rgba(0, 255, 163, 0.2) !important;
}

div.stButton > button {
    background: linear-gradient(90deg, #00ffa3, #00d285);
    color: #0b101c;
    font-weight: 700;
    border: none;
    border-radius: 8px;
    padding: 0.6rem 1.2rem;
    transition: all 0.3s;
    text-transform: uppercase;
    font-size: 12px;
    letter-spacing: 1px;
}

div.stButton > button:hover {
    box-shadow: 0 0 20px rgba(0, 255, 163, 0.4);
    transform: translateY(-2px);
    color: #000;
}

/* Badge Styles */
.badge {
    padding: 4px 8px;
    border-radius: 4px;
    font-size: 11px;
    font-weight: 600;
    text-transform: uppercase;
}
.badge-critical { background: rgba(255, 92, 87, 0.1); color: #ff5c57; border: 1px solid rgba(255, 92, 87, 0.2); }
.badge-high { background: rgba(255, 184, 107, 0.1); color: #ffb86b; border: 1px solid rgba(255, 184, 107, 0.2); }
.badge-medium { background: rgba(0, 210, 255, 0.1); color: #00d2ff; border: 1px solid rgba(0, 210, 255, 0.2); }
.badge-low { background: rgba(0, 255, 163, 0.1); color: #00ffa3; border: 1px solid rgba(0, 255, 163, 0.2); }

/* Pulse Animation Class */
.pulse {
    animation: pulse-green 2s infinite;
}

</style>
"""
st.markdown(NEON_CSS, unsafe_allow_html=True)

# --------- Helper Components ----------
def cyber_card(title, children):
    st.markdown(f"""
    <div class="cyber-card">
        <h3 style="margin-top:0; font-size: 16px; margin-bottom: 15px;">{title}</h3>
        {children}
    </div>
    """, unsafe_allow_html=True)

def metric_card(label, value, delta=None):
    delta_html = f"<span style='color: #00ffa3; font-size: 12px;'>{delta}</span>" if delta else ""
    return f"""
    <div class="cyber-card" style="padding: 20px;">
        <div class="metric-label">{label}</div>
        <div style="display: flex; align-items: baseline; gap: 8px; margin-top: 8px;">
            <div class="metric-value">{value}</div>
            {delta_html}
        </div>
    </div>
    """

# --------- Pages ----------

def login_page():
    col1, col2, col3 = st.columns([1, 1, 1])
    with col2:
        st.markdown('<div style="height: 100px;"></div>', unsafe_allow_html=True) 
        # Using a container to simulate the card
        with st.container():
            st.markdown("""
                <div style="text-align: center; margin-bottom: 30px;">
                    <div class="lock-icon">🛡️</div>
                    <h2 style="color: #00ffa3 !important; font-size: 28px;">CyberSploit</h2>
                    <p style="color: #94a3b8; font-size: 14px;">Secure Access Portal</p>
                </div>
            """, unsafe_allow_html=True)
            
            email = st.text_input("Email Address", placeholder="analyst@cybersploit.io")
            password = st.text_input("Password", type="password", placeholder="••••••••")
            
            st.markdown("<br>", unsafe_allow_html=True)
            if st.button("Access System", use_container_width=True):
                if email and password:
                    st.session_state.logged_in = True
                    st.rerun()
                else:
                    st.error("Invalid credentials")

def sidebar_nav():
    with st.sidebar:
        st.markdown('<div class="nav-header">🛡️ CyberSploit</div>', unsafe_allow_html=True)
        st.markdown("<br>", unsafe_allow_html=True)
        
        # Navigation
        st.markdown("<p style='color:#64748b; font-size:12px; font-weight:600; padding-left:10px; margin-bottom:5px;'>MENU</p>", unsafe_allow_html=True)
        page = st.radio("Navigation", 
            ["Dashboard", "Technology Map", "Vulnerability Scanner", "Evasion Engine", "Reports"],
            label_visibility="collapsed"
        )
        st.session_state.current_page = page
        
        st.markdown("<br><br>", unsafe_allow_html=True)
        st.markdown("<p style='color:#64748b; font-size:12px; font-weight:600; padding-left:10px; margin-bottom:5px;'>CURRENT TARGET</p>", unsafe_allow_html=True)
        st.markdown("""
        <div class="cyber-card" style="padding:12px; border-color: rgba(0,255,163,0.3); background: rgba(0,255,163,0.02);">
            <div style="font-size:11px; color:#94a3b8;">ACTIVE SESSION</div>
            <div style="color:#00ffa3; font-family:'JetBrains Mono'; font-size:13px; margin-top:4px;">target-website.com</div>
        </div>
        """, unsafe_allow_html=True)
        
        if st.button("Logout"):
            st.session_state.logged_in = False
            st.rerun()

def dashboard_view():
    # Top Bar
    col1, col2 = st.columns([3, 1])
    with col1:
        st.title("Security Dashboard")
        st.markdown("<span style='color:#94a3b8;'>Overview of real-time security posture and scan performance.</span>", unsafe_allow_html=True)
    with col2:
        st.markdown('<div style="text-align: right; padding-top: 10px;"><span class="badge badge-low">Analyst Active</span></div>', unsafe_allow_html=True)

    # Quick Scan Input
    st.markdown("<br>", unsafe_allow_html=True)
    st.markdown('<div class="cyber-card">', unsafe_allow_html=True)
    c1, c2 = st.columns([5, 1])
    with c1:
        target_url = st.text_input("Quick Scan Target", placeholder="https://target-website.com", label_visibility="collapsed")
    with c2:
        if st.button("⚡ Start", use_container_width=True):
            if target_url:
                with st.spinner("Scanning target..."):
                    try:
                        # Ensure target has scheme
                        if not target_url.startswith("http://") and not target_url.startswith("https://"):
                            target_url = "http://" + target_url
                            
                        # Get Evasion Params from Session State
                        evasion_on = (
                            st.session_state.get("waf_evasion", False) or 
                            st.session_state.get("ua_toggle", False) or
                            st.session_state.get("po_toggle", False)
                        )
                        delay_val = st.session_state.get("scan_delay", 0.0) or st.session_state.get("throttle_delay", 0.0)
                        
                        # Run the scanner natively
                        results = run_scan_sync(
                            target_url, 
                            plugin_manager, 
                            max_pages=20, 
                            evasion_enabled=evasion_on, 
                            delay=delay_val
                        )
                        
                        st.session_state.scan_results = results
                        st.session_state.last_target = target_url
                        
                        if "scan_history_count" not in st.session_state:
                            st.session_state.scan_history_count = 0
                        st.session_state.scan_history_count += 1
                        
                        st.success("Scan completed!")
                        st.rerun()
                    except Exception as e:
                        st.error(f"Scan failed: {e}")
            else:
                st.warning("Please enter a URL")
    st.markdown('</div>', unsafe_allow_html=True)
    
    # Process Results
    results = st.session_state.get("scan_results", [])
    
    # Calculate Stats
    total_issues = 0
    critical = 0
    high = 0
    medium = 0
    
    findings_list = []
    
    for page in results:
        for plugin in page.get("plugins", []):
            sev = plugin.get("severity", "low").lower()
            if sev == "critical": critical += 1
            elif sev == "high": high += 1
            elif sev == "medium": medium += 1
            
            if sev in ["critical", "high", "medium"]:
                total_issues += 1
                findings_list.append(plugin)

    # Stats Row
    c1, c2, c3, c4 = st.columns(4)
    total_scans_num = st.session_state.get("scan_history_count", 0)
    with c1: st.markdown(metric_card("Total Scans", str(total_scans_num), ""), unsafe_allow_html=True)
    with c2: st.markdown(metric_card("Critical Issues", str(critical), ""), unsafe_allow_html=True)
    with c3: st.markdown(metric_card("High Priority", str(high), ""), unsafe_allow_html=True)
    with c4: st.markdown(metric_card("Issues Found", str(total_issues), ""), unsafe_allow_html=True)
    
    if results:
        st.markdown(f"### Results for {st.session_state.get('last_target', 'Unknown')}")
        
        # Display Tech Stack (ComponentChecks)
        techs = []
        for page in results:
            for p in page.get("plugins", []):
                if p.get("id") == "comp-001":
                     for c in p.get("details", {}).get("components", []):
                         techs.append(c)
        
        if techs:
            st.markdown("#### Detected Technologies")
            st.markdown('<div class="cyber-card">', unsafe_allow_html=True)
            for t in techs:
                color = "badge-critical" if t.get("status") == "Outdated" else "badge-low"
                st.markdown(f"""
                <div style="display:flex; justify-content:space-between; padding: 10px 0; border-bottom: 1px solid #1e293b;">
                    <div>
                        <div style="font-weight:bold; color:white;">{t['name']}</div>
                        <div style="font-size:12px; color:#94a3b8;">Version: {t['version']}</div>
                    </div>
                    <div>
                         <span class="badge {color}">{t['status']}</span>
                    </div>
                </div>
                """, unsafe_allow_html=True)
            st.markdown('</div>', unsafe_allow_html=True)

        # Display Findings
        st.markdown("#### Security Findings")
        for f in findings_list:
            sev = f.get("severity", "low").lower()
            color = f"badge-{sev}"
            title = f.get("title", "Unknown Issue")
            desc = f.get("description", "")
            details = f.get("details", {})
            issues = details.get("issues", [])
            
            issues_html = ""
            if issues:
                issues_html = "<ul style='margin-top:5px; color:#94a3b8;'>" + "".join([f"<li>{i}</li>" for i in issues]) + "</ul>"

            st.markdown(f"""
            <div class="cyber-card" style="border-left: 4px solid var(--neon-{ 'green' if sev=='low' else 'blue' if sev=='medium' else 'orange' if sev=='high' else 'red' });">
                <div style="display:flex; justify-content:space-between; align-items:center;">
                    <div style="font-weight:bold; color:white; font-size: 16px;">{title}</div>
                    <span class="badge {color}">{sev.upper()}</span>
                </div>
                <div style="margin-top: 10px; color: #e0e6ed;">{desc}</div>
                {issues_html}
            </div>
            """, unsafe_allow_html=True)

            # AI Verification Button
            if st.session_state.get("ai_verification", False):
                ai_key = f"ai_btn_{title}_{f.get('id', 'unk')}"
                if st.button(f"🤖 Verify '{title}' with AI", key=ai_key):
                     with st.spinner("Consulting AI Assistant..."):
                         if not client:
                             st.error("OpenAI API Key not configured. Please add OPENAI_API_KEY to secrets.toml")
                         else:
                             try:
                                 prompt = f"""
                                 You are a cybersecurity expert. Analyze the following vulnerability finding:
                                 
                                 Title: {title}
                                 Details: {json.dumps(details)}
                                 
                                 Is this likely a True Positive or False Positive? Explain briefly and give a risk score (0-10).
                                 Return JSON: {{"status": "TP"|"FP", "confidence": "High"|"Medium"|"Low", "explanation": "..."}}
                                 """
                                 
                                 completion = client.chat.completions.create(
                                     model="gpt-3.5-turbo",
                                     messages=[{"role": "user", "content": prompt}],
                                     response_format={"type": "json_object"}
                                 )
                                 
                                 content = completion.choices[0].message.content
                                 analysis = json.loads(content)
                                 
                                 status_color = "#00ffa3" if analysis.get("status") == "TP" else "#ff5c57"
                                 st.markdown(f"""
                                 <div style="background: rgba(255,255,255,0.05); padding: 15px; border-radius: 8px; border: 1px solid {status_color}; margin-top: 10px;">
                                     <strong style="color: {status_color}">Verdict: {analysis.get('status')} ({analysis.get('confidence')} Confidence)</strong>
                                     <p style="color: #ccc; margin-top: 5px;">{analysis.get('explanation')}</p>
                                 </div>
                                 """, unsafe_allow_html=True)
                             except Exception as e:
                                 st.error(f"Error connecting to AI service: {e}")
            
    else:
        st.info("No scan results. Enter a URL above to start.")



def tech_map_view():
    st.title("Technology Mapping")
    st.markdown("Intelligent technology stack detection and analysis")
    
    results = st.session_state.get("scan_results", [])
    
    st.markdown('<div class="cyber-card">', unsafe_allow_html=True)
    st.markdown("### Frameworks & Runtime")
    
    techs = []
    for page in results:
        for p in page.get("plugins", []):
            if p.get("id") == "comp-001":
                 for c in p.get("details", {}).get("components", []):
                     techs.append(c)
    
    if techs:
        # Deduplicate based on name
        unique_techs = {}
        for t in techs:
            unique_techs[t['name']] = t
            
        for t in unique_techs.values():
            color = "badge-critical" if t.get("status") == "Outdated" else "badge-low"
            st.markdown(f"""
            <div style="display:flex; justify-content:space-between; padding: 10px 0; border-bottom: 1px solid #1e293b;">
                <div>
                    <div style="font-weight:bold; color:white;">{t['name']}</div>
                    <div style="font-size:12px; color:#94a3b8;">Version: {t['version']}</div>
                </div>
                <div>
                     <span class="badge {color}">{t['status']}</span>
                </div>
            </div>
            """, unsafe_allow_html=True)
    else:
        st.info("No technology data found. Run a scan from the Dashboard to map technologies.")
        
    st.markdown('</div>', unsafe_allow_html=True)

    st.markdown("### API Endpoints")
    st.info("API Endpoint enumeration is not yet supported by active plugins.")

def vuln_scanner_view():
    st.title("Vulnerability Scanner")
    
    # Controls
    st.markdown('<div class="cyber-card">', unsafe_allow_html=True)
    c1, c2, c3 = st.columns([1, 1, 2])
    with c1:
        st.toggle("WAF Evasion", value=False, key="waf_evasion")
    with c2:
        st.toggle("AI Smart Verification", value=False, key="ai_verification")
    with c3:
        st.slider("Scan Throttle (s)", 0.0, 5.0, 0.0, step=0.5, key="scan_delay")
    st.markdown('</div>', unsafe_allow_html=True)
    
    # Calculate real severity counts
    results = st.session_state.get("scan_results", [])
    sev_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    
    for page in results:
        for p in page.get("plugins", []):
            sev = p.get("severity", "info").lower()
            if sev == "critical": sev_counts["Critical"] += 1
            elif sev == "high": sev_counts["High"] += 1
            elif sev == "medium": sev_counts["Medium"] += 1
            elif sev == "low": sev_counts["Low"] += 1
            
    # Charts
    st.markdown("### Vulnerability Distribution")
    source = pd.DataFrame({
        'Severity': ['Critical', 'High', 'Medium', 'Low'],
        'Count': [sev_counts["Critical"], sev_counts["High"], sev_counts["Medium"], sev_counts["Low"]]
    })
    
    c = alt.Chart(source).mark_bar().encode(
        x=alt.X('Severity', sort=['Critical', 'High', 'Medium', 'Low']),
        y='Count',
        color=alt.Color('Severity', scale=alt.Scale(
            domain=['Critical', 'High', 'Medium', 'Low'],
            range=['#ff5c57', '#ffb86b', '#00d2ff', '#00ffa3']
        ))
    ).properties(height=300)
    
    st.altair_chart(c, use_container_width=True)
    
    # Findings List
    st.markdown("### OWASP Top 10 Findings")
    # Dynamic OWASP Findings from Real Data
    results = st.session_state.get("scan_results", [])
    
    # Initialize counters for the 3 categories we detect
    owasp_stats = {
        "A02": {"name": "Cryptographic Failures", "count": 0, "sev": "High", "ids": ["tls-001", "crypto-002"]},
        "A05": {"name": "Security Misconfiguration", "count": 0, "sev": "Medium", "ids": ["header-missing-001", "sens-001"]},
        "A06": {"name": "Vulnerable Components", "count": 0, "sev": "Medium", "ids": ["comp-001"]}
    }
    
    # Tally results
    if results:
        for page in results:
            for p in page.get("plugins", []):
                # Count everything except info severity as findings
                sev = p.get("severity", "info").lower()
                if sev == "info":
                    continue
                    
                pid = p.get("id")
                # Add to total counts dynamically if matched
                for cat_id, data in owasp_stats.items():
                    if pid in data["ids"]:
                        # Rather than just raw count, let's count individual issues, or at least mark the page.
                        # For simplicity, we'll increment by 1 for every plugin trigger on that category
                        data["count"] += 1
                        if sev == "critical":
                            data["sev"] = "Critical"
                        elif sev == "high" and data["sev"] != "Critical":
                            data["sev"] = "High"
    
    # Format for display
    findings = []
    for cat_id, data in owasp_stats.items():
        # Show all 3 categories even if 0 count, to show coverage
        findings.append({
            "id": cat_id, 
            "name": data["name"], 
            "count": data["count"], 
            "sev": data["sev"] if data["count"] > 0 else "Low"
        })
    
    for f in findings:
        sev_class = f"badge-{f['sev'].lower()}"
        st.markdown(f"""
        <div class="cyber-card" style="display:flex; justify-content:space-between; align-items:center; padding: 15px;">
            <div>
                <span style="color:var(--neon-green); font-family:monospace; margin-right:10px;">[{f['id']}]</span>
                <span style="font-weight:600; color:white;">{f['name']}</span>
                <div style="font-size:12px; color:#94a3b8; margin-top:4px;">{f['count']} instances found</div>
            </div>
            <span class="badge {sev_class}">{f['sev']}</span>
        </div>
        """, unsafe_allow_html=True)

def evasion_view():
    st.title("WAF Evasion & Stealth")
    
    st.warning("⚠️ Security Research Use Only. Ensure you have explicit permission.")
    
    c1, c2 = st.columns(2)
    with c1:
        st.markdown('<div class="cyber-card">', unsafe_allow_html=True)
        st.subheader("User-Agent Rotation")
        st.toggle("Active", value=True, key="ua_toggle")
        st.caption("Rotate through different browser user agents to avoid fingerprinting")
        st.markdown('</div>', unsafe_allow_html=True)
        
        st.markdown('<div class="cyber-card">', unsafe_allow_html=True)
        st.subheader("Request Throttling")
        st.toggle("Active", value=True, key="rt_toggle")
        st.caption("Add delays between requests to appear as legitimate traffic")
        st.markdown('</div>', unsafe_allow_html=True)
        
    with c2:
        st.markdown('<div class="cyber-card">', unsafe_allow_html=True)
        st.subheader("Payload Obfuscation")
        st.toggle("Active", value=True, key="po_toggle")
        st.caption("Encode and transform attack payloads to bypass WAF signatures")
        st.markdown('</div>', unsafe_allow_html=True)
        
        st.markdown('<div class="cyber-card" style="opacity:0.5;">', unsafe_allow_html=True)
        st.subheader("Header Mutation")
        st.toggle("Inactive", value=False, key="hm_toggle", disabled=True)
        st.caption("Modify HTTP headers to evade header-based detection rules")
        st.markdown('</div>', unsafe_allow_html=True)

    st.markdown("### Evasion Parameters")
    st.slider("Request Throttle Delay (s)", 0.0, 10.0, 2.0, key="throttle_delay")
    st.select_slider("Obfuscation Level", options=["Level 1", "Level 2", "Level 3"], value="Level 3", key="obf_level")

def reports_view():
    st.title("Security Reports")
    st.markdown("<span style='color:#94a3b8;'>Generate and download detailed assessment reports.</span><br><br>", unsafe_allow_html=True)
    
    col1, col2 = st.columns([2, 1])
    
    with col1:
        st.markdown('<div class="cyber-card">', unsafe_allow_html=True)
        st.subheader("Generate Report")
        st.write("Select the scan result you wish to export.")
        
        # Read active scan from state
        if st.session_state.get("last_target"):
            target = st.session_state.last_target
            scan_selection = st.selectbox("Select Scan Session", [f"Active Session - {target}"])
        else:
            scan_selection = st.selectbox("Select Scan Session", ["No active scans. Please run a scan from the Dashboard."])
        
        st.markdown("<br>", unsafe_allow_html=True)
        st.markdown("**Report Configuration**")
        c1, c2 = st.columns(2)
        with c1:
            inc_exec = st.checkbox("Include Executive Summary", value=True)
            inc_tech = st.checkbox("Include Technical Details", value=True)
        with c2:
            inc_raw = st.checkbox("Include Raw Logs", value=False)
            anon_data = st.checkbox("Anonymize Sensitive Data", value=True)
            
        st.markdown("<br>", unsafe_allow_html=True)
        
        btn_col1, btn_col2 = st.columns(2)
        with btn_col1:
            if st.button("📄 Download JSON Report", use_container_width=True):
                if st.session_state.get("scan_results"):
                    results = st.session_state.scan_results
                    
                    # Apply configurations to export data
                    export_data = {}
                    if inc_exec:
                        export_data["executive_summary"] = {
                            "target": st.session_state.get("last_target"),
                            "status": "Completed",
                            "pages_scanned": len(results)
                        }
                    if inc_tech:
                        export_data["technical_details"] = results
                    if inc_raw:
                        export_data["raw_logs"] = "Raw logs not retained in memory."
                    
                    # Anonymization (simple mask for demo purposes)
                    if anon_data and inc_tech:
                        for page in export_data.get("technical_details", []):
                            page["url"] = "http://[REDACTED]"
                            
                    st.download_button(
                        label="Confirm Download JSON",
                        data=json.dumps(export_data, indent=2),
                        file_name="report_configured.json",
                        mime="application/json"
                    )
                else:
                    st.warning("No active scan data to export.")

        with btn_col2:
            if st.button("📊 Download CSV Report", use_container_width=True):
                if st.session_state.get("scan_results"):
                    # Flatten the session results similarly to the backend export endpoint
                    rows = []
                    for page in st.session_state.scan_results:
                        for plug in page.get("plugins", []):
                            rows.append({
                                "page": page.get("url"),
                                "status": page.get("meta", {}).get("status"),
                                "plugin_id": plug.get("id"),
                                "title": plug.get("title"),
                                "severity": plug.get("severity"),
                                "details": plug.get("details")
                            })
                    if rows:
                        df = pd.DataFrame(rows)
                        st.download_button(
                            label="Confirm Download CSV",
                            data=df.to_csv(index=False),
                            file_name="report_summary.csv",
                            mime="text/csv"
                        )
                else:
                    st.warning("No active scan data to export.")

        st.markdown('</div>', unsafe_allow_html=True)

    with col2:
        st.markdown('<div class="cyber-card">', unsafe_allow_html=True)
        st.subheader("Report History")
        
        history_html = """
        <div style="margin-top:15px; color:#94a3b8; font-size:14px; text-align:center; padding: 20px;">
            No historical reports found.
            <br><span style="font-size:12px;">Persistent storage is disabled.</span>
        </div>
        """
        st.markdown(history_html, unsafe_allow_html=True)
        st.markdown('</div>', unsafe_allow_html=True)

# --------- Main Router Logic ----------

if not st.session_state.logged_in:
    login_page()
else:
    sidebar_nav()
    
    if st.session_state.current_page == "Dashboard":
        dashboard_view()
    elif st.session_state.current_page == "Technology Map":
        tech_map_view()
    elif st.session_state.current_page == "Vulnerability Scanner":
        vuln_scanner_view()
    elif st.session_state.current_page == "Evasion Engine":
        evasion_view()
    elif st.session_state.current_page == "Reports":
        reports_view()
