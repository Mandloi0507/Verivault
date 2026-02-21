"""
Secure KYC Search System — Core Banking KYC Division Portal
Bank-grade dark-themed officer portal with searchable encryption.
UI-only file. All backend logic is untouched.
"""

import sys
import os
import math

# Add project root to path so backend imports work
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import streamlit as st
import pandas as pd
from backend.database import init_db, register_officer, authenticate_officer, officer_exists
from backend.search_engine import register_customer, secure_search
from backend.audit_logger import log_action, get_audit_logs, get_archived_logs, get_audit_stats, _rotate_logs_if_needed

# --- Initialize Database ---
init_db()

# --- Page Config ---
st.set_page_config(
    page_title="Core Banking | KYC Division",
    page_icon="",
    layout="wide",
    initial_sidebar_state="expanded",
)


# ============================================================
# CUSTOM CSS — BANK-GRADE DARK THEME
# ============================================================
st.markdown("""
<style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800&display=swap');

    /* ====== Global ====== */
    *, *::before, *::after { font-family: 'Inter', sans-serif !important; }
    .stApp {
        background: #0B1420;
        color: #E6EDF3;
    }

    /* ====== Sidebar as Vertical Nav ====== */
    section[data-testid="stSidebar"] {
        background: #111C2B !important;
        border-right: 1px solid rgba(255,255,255,0.06);
        min-width: 280px !important;
        max-width: 280px !important;
    }
    section[data-testid="stSidebar"] .stMarkdown p,
    section[data-testid="stSidebar"] .stMarkdown h1,
    section[data-testid="stSidebar"] .stMarkdown h2,
    section[data-testid="stSidebar"] .stMarkdown h3,
    section[data-testid="stSidebar"] .stMarkdown h4 {
        color: #E6EDF3 !important;
    }
    section[data-testid="stSidebar"] .stRadio label {
        color: #9FB3C8 !important;
        font-size: 14px !important;
    }
    section[data-testid="stSidebar"] .stRadio div[role="radiogroup"] label[data-selected="true"] {
        color: #2ECC71 !important;
        font-weight: 600 !important;
    }

    /* ====== Headers ====== */
    h1, h2, h3 {
        color: #E6EDF3 !important;
        font-weight: 700 !important;
        letter-spacing: -0.3px;
    }
    h1 { font-size: 1.75em !important; }

    /* ====== Input Fields ====== */
    .stTextInput > div > div > input,
    .stDateInput > div > div > input {
        background: #111C2B !important;
        border: 1px solid rgba(255,255,255,0.08) !important;
        color: #E6EDF3 !important;
        border-radius: 8px !important;
        padding: 12px 16px !important;
        font-size: 14px !important;
        transition: border-color 0.2s ease !important;
    }
    .stTextInput > div > div > input:focus,
    .stDateInput > div > div > input:focus {
        border-color: #2ECC71 !important;
        box-shadow: 0 0 0 2px rgba(46,204,113,0.12) !important;
    }
    .stTextInput label, .stTextArea label, .stDateInput label {
        color: #9FB3C8 !important;
        font-weight: 500 !important;
        font-size: 12px !important;
        text-transform: uppercase;
        letter-spacing: 0.8px;
    }

    /* ====== Buttons ====== */
    .stButton > button {
        background: #2ECC71 !important;
        color: #0B1420 !important;
        border: none !important;
        border-radius: 8px !important;
        padding: 12px 32px !important;
        font-weight: 700 !important;
        font-size: 14px !important;
        letter-spacing: 0.4px;
        transition: all 0.2s ease !important;
    }
    .stButton > button:hover {
        background: #27AE60 !important;
        transform: translateY(-1px) !important;
        box-shadow: 0 4px 16px rgba(46,204,113,0.25) !important;
    }

    /* ====== Notifications ====== */
    .stSuccess, div[data-testid="stNotification"][data-type="success"] {
        background: rgba(46,204,113,0.08) !important;
        border: 1px solid rgba(46,204,113,0.3) !important;
        border-radius: 8px !important;
        color: #2ECC71 !important;
    }
    .stError, div[data-testid="stNotification"][data-type="error"] {
        background: rgba(231,76,60,0.08) !important;
        border: 1px solid rgba(231,76,60,0.3) !important;
        border-radius: 8px !important;
        color: #E74C3C !important;
    }
    .stWarning, div[data-testid="stNotification"][data-type="warning"] {
        background: rgba(241,196,15,0.08) !important;
        border: 1px solid rgba(241,196,15,0.3) !important;
        border-radius: 8px !important;
        color: #F1C40F !important;
    }
    .stInfo, div[data-testid="stNotification"][data-type="info"] {
        background: rgba(159,179,200,0.08) !important;
        border: 1px solid rgba(159,179,200,0.2) !important;
        border-radius: 8px !important;
        color: #9FB3C8 !important;
    }

    /* ====== Metrics ====== */
    div[data-testid="stMetric"] {
        background: #162435;
        border: 1px solid rgba(255,255,255,0.06);
        border-radius: 10px;
        padding: 18px;
    }
    div[data-testid="stMetric"] label { color: #9FB3C8 !important; font-size: 11px !important; text-transform: uppercase; letter-spacing: 0.6px;}
    div[data-testid="stMetric"] div[data-testid="stMetricValue"] { color: #2ECC71 !important; font-weight: 700 !important; }

    /* ====== Dataframes ====== */
    .stDataFrame { border-radius: 8px; overflow: hidden; }

    /* ====== Tabs ====== */
    .stTabs [data-baseweb="tab-list"] { gap: 4px; background: #111C2B; padding: 4px; border-radius: 10px; }
    .stTabs [data-baseweb="tab"] { background: transparent; border-radius: 8px; color: #9FB3C8; font-weight: 600; padding: 10px 20px; border: none; font-size: 13px; }
    .stTabs [aria-selected="true"] { background: #2ECC71 !important; color: #0B1420 !important; }

    /* ====== Dividers ====== */
    hr { border-color: rgba(255,255,255,0.06) !important; }

    /* ====== Custom Components ====== */
    .bank-card {
        background: #162435;
        border: 1px solid rgba(255,255,255,0.06);
        border-radius: 12px;
        padding: 24px;
        margin-bottom: 16px;
    }
    .bank-card:hover { border-color: rgba(46,204,113,0.2); }
    .bank-card .label {
        color: #9FB3C8;
        font-size: 11px;
        text-transform: uppercase;
        letter-spacing: 1px;
        margin-bottom: 4px;
    }
    .bank-card .value {
        color: #E6EDF3;
        font-size: 15px;
        font-weight: 500;
        margin-bottom: 14px;
        font-family: 'JetBrains Mono', 'Consolas', monospace !important;
    }
    .badge-verified {
        background: rgba(46,204,113,0.12);
        color: #2ECC71;
        padding: 4px 14px;
        border-radius: 20px;
        font-size: 11px;
        font-weight: 700;
        letter-spacing: 0.5px;
        display: inline-block;
        border: 1px solid rgba(46,204,113,0.2);
    }
    .badge-candidate {
        background: rgba(241,196,15,0.12);
        color: #F1C40F;
        padding: 4px 14px;
        border-radius: 20px;
        font-size: 11px;
        font-weight: 700;
        letter-spacing: 0.5px;
        display: inline-block;
        border: 1px solid rgba(241,196,15,0.2);
    }
    .login-container {
        max-width: 420px;
        margin: 80px auto;
        background: #162435;
        border: 1px solid rgba(255,255,255,0.06);
        border-radius: 16px;
        padding: 48px 40px;
    }
    .login-header {
        text-align: center;
        margin-bottom: 36px;
    }
    .login-header h2 { font-size: 1.3em !important; margin-bottom: 6px; }
    .login-header p { color: #9FB3C8; font-size: 13px; }
    .status-dot {
        display: inline-block;
        width: 6px; height: 6px;
        border-radius: 50%;
        background: #2ECC71;
        margin-right: 8px;
        vertical-align: middle;
    }
    .status-dot-warn {
        display: inline-block;
        width: 6px; height: 6px;
        border-radius: 50%;
        background: #F1C40F;
        margin-right: 8px;
        vertical-align: middle;
    }
    .nav-section-title {
        color: #9FB3C8;
        font-size: 10px;
        text-transform: uppercase;
        letter-spacing: 1.5px;
        font-weight: 700;
        margin-bottom: 8px;
        margin-top: 4px;
    }
    .success-commit {
        background: rgba(46,204,113,0.06);
        border: 1px solid rgba(46,204,113,0.2);
        border-radius: 12px;
        padding: 24px;
        margin-top: 16px;
    }
    .success-commit h4 { color: #2ECC71 !important; margin-bottom: 4px; }
    .success-commit p { color: #9FB3C8; font-size: 13px; margin: 0; }
    .rate-limit-banner {
        background: rgba(231,76,60,0.08);
        border: 1px solid rgba(231,76,60,0.3);
        border-radius: 10px;
        padding: 20px 24px;
        margin: 12px 0;
    }
    .rate-limit-banner p { color: #E74C3C; margin: 0; font-weight: 600; font-size: 14px; }
    .dup-warning {
        background: rgba(241,196,15,0.06);
        border: 1px solid rgba(241,196,15,0.2);
        border-radius: 10px;
        padding: 20px 24px;
        margin: 12px 0;
    }
    .dup-warning h4 { color: #F1C40F !important; margin-bottom: 4px; font-size: 14px; }
    .dup-warning p { color: #9FB3C8; font-size: 13px; margin: 0; }
    .verified-banner {
        background: rgba(46,204,113,0.06);
        border: 1px solid rgba(46,204,113,0.2);
        border-radius: 10px;
        padding: 20px 24px;
        margin: 12px 0;
    }
    .verified-banner h4 { color: #2ECC71 !important; margin-bottom: 4px; font-size: 14px; }
    .verified-banner p { color: #9FB3C8; font-size: 13px; margin: 0; }

    /* ====== Hide Streamlit Chrome ====== */
    #MainMenu {visibility: hidden;}
    footer {visibility: hidden;}
    header {visibility: hidden;}

    /* ====== Scrollbar ====== */
    ::-webkit-scrollbar { width: 6px; height: 6px; }
    ::-webkit-scrollbar-track { background: #0B1420; }
    ::-webkit-scrollbar-thumb { background: rgba(255,255,255,0.1); border-radius: 3px; }
    ::-webkit-scrollbar-thumb:hover { background: rgba(255,255,255,0.2); }
</style>
""", unsafe_allow_html=True)


# ============================================================
# UI MASKING FUNCTIONS (display-level overrides)
# ============================================================

def ui_mask_phone(phone: str) -> str:
    """Phone: show first 2 and last 2 digits. Example: 7483045 -> 74**45"""
    if not phone or len(phone) < 4:
        return "****"
    return phone[:2] + "*" * (len(phone) - 4) + phone[-2:]


def ui_mask_pan(pan: str) -> str:
    """PAN: show first 2 and last 2 chars. Example: FVDAF1234K -> FV******4K"""
    if not pan or len(pan) < 4:
        return "****"
    return pan[:2] + "*" * (len(pan) - 4) + pan[-2:]


def ui_mask_address(address: str) -> str:
    """Address: show first word, mask rest. Example: Bangalore MG Road -> Bangalore *****"""
    if not address:
        return "****"
    parts = address.split(" ", 1)
    if len(parts) == 1:
        return address
    return parts[0] + " " + "*" * len(parts[1])


# ============================================================
# SESSION STATE
# ============================================================
if "authenticated" not in st.session_state:
    st.session_state.authenticated = False
if "auth_officer_id" not in st.session_state:
    st.session_state.auth_officer_id = ""
if "current_page" not in st.session_state:
    st.session_state.current_page = "Officer Dashboard"
if "audit_page" not in st.session_state:
    st.session_state.audit_page = 0


# ============================================================
# RENDER: LOGIN SCREEN
# ============================================================
def render_login():
    """Full-screen officer authentication login."""
    st.markdown("""
    <div class="login-container">
        <div class="login-header">
            <h2>CORE BANKING SYSTEM</h2>
            <p>KYC Division — Officer Authentication Required</p>
        </div>
    </div>
    """, unsafe_allow_html=True)

    col_spacer_l, col_form, col_spacer_r = st.columns([1.5, 1, 1.5])
    with col_form:
        st.markdown("<p style='color:#9FB3C8; font-size:12px; text-transform:uppercase; letter-spacing:1px; font-weight:600;'>Officer Credentials</p>", unsafe_allow_html=True)
        login_id = st.text_input("Officer ID", placeholder="Enter Officer ID", key="login_oid", label_visibility="collapsed")
        login_key = st.text_input("Security Key", placeholder="Enter Security Key", type="password", key="login_skey", label_visibility="collapsed")

        st.markdown("")
        if st.button("Authenticate", key="btn_login", use_container_width=True):
            if not login_id.strip() or not login_key.strip():
                st.error("Both Officer ID and Security Key are required.")
            else:
                oid = login_id.strip()
                skey = login_key.strip()
                with st.spinner("Verifying credentials..."):
                    if not officer_exists(oid):
                        register_officer(oid, skey)
                        log_action(oid, "AUTH_REGISTER", f"officer_id={oid}", "SUCCESS")
                        st.session_state.authenticated = True
                        st.session_state.auth_officer_id = oid
                        st.rerun()
                    else:
                        if authenticate_officer(oid, skey):
                            log_action(oid, "AUTH_SUCCESS", f"officer_id={oid}", "SUCCESS")
                            st.session_state.authenticated = True
                            st.session_state.auth_officer_id = oid
                            st.rerun()
                        else:
                            log_action(oid, "AUTH_FAILURE", f"officer_id={oid}", "FAILURE")
                            st.error("Authentication Failed. Invalid credentials.")

        st.markdown("""
        <div style='margin-top:16px; padding:12px; background:rgba(159,179,200,0.04); border-radius:8px; border:1px solid rgba(255,255,255,0.04);'>
            <p style='color:#9FB3C8; font-size:11px; margin:0; text-align:center;'>First-time officers are registered on initial authentication. Security keys are hashed and never stored in plaintext.</p>
        </div>
        """, unsafe_allow_html=True)


# ============================================================
# RENDER: SIDEBAR NAVIGATION
# ============================================================
def render_sidebar():
    """Fixed left vertical navigation panel."""
    with st.sidebar:
        # Branding
        st.markdown("""
        <div style='padding: 8px 0 4px 0;'>
            <p style='color:#2ECC71; font-size:11px; font-weight:700; letter-spacing:2px; margin:0;'>CORE BANKING</p>
            <p style='color:#E6EDF3; font-size:18px; font-weight:800; margin:4px 0 0 0; letter-spacing:-0.3px;'>KYC DIVISION</p>
        </div>
        """, unsafe_allow_html=True)

        st.markdown("---")

        # Navigation
        st.markdown("<p class='nav-section-title'>NAVIGATION</p>", unsafe_allow_html=True)

        page = st.radio(
            "nav",
            options=[
                "Officer Dashboard",
                "Customer Registration",
                "Secure Customer Search",
                "Audit Logs",
            ],
            index=["Officer Dashboard", "Customer Registration", "Secure Customer Search", "Audit Logs"].index(st.session_state.current_page),
            key="nav_radio",
            label_visibility="collapsed",
        )
        st.session_state.current_page = page

        st.markdown("---")

        # System Status
        st.markdown("<p class='nav-section-title'>SYSTEM STATUS</p>", unsafe_allow_html=True)
        st.markdown("""
        <div style='background:#162435; border:1px solid rgba(255,255,255,0.06); border-radius:10px; padding:14px;'>
            <p style='color:#E6EDF3; margin:0 0 10px 0; font-size:12px;'><span class="status-dot"></span> Database Online</p>
            <p style='color:#E6EDF3; margin:0 0 10px 0; font-size:12px;'><span class="status-dot"></span> AES-256 Enabled</p>
            <p style='color:#E6EDF3; margin:0 0 10px 0; font-size:12px;'><span class="status-dot"></span> Searchable Encryption Active</p>
            <p style='color:#E6EDF3; margin:0 0 10px 0; font-size:12px;'><span class="status-dot"></span> HMAC-SHA256 Hashing</p>
            <p style='color:#E6EDF3; margin:0 0 0 0; font-size:12px;'><span class="status-dot"></span> Audit Log Rotation</p>
        </div>
        """, unsafe_allow_html=True)

        st.markdown("---")

        # Officer Info
        st.markdown("<p class='nav-section-title'>ACTIVE SESSION</p>", unsafe_allow_html=True)
        st.markdown(f"""
        <div style='background:#162435; border:1px solid rgba(255,255,255,0.06); border-radius:10px; padding:14px;'>
            <p style='color:#9FB3C8; font-size:10px; text-transform:uppercase; letter-spacing:1px; margin:0 0 4px 0;'>Officer ID</p>
            <p style='color:#2ECC71; font-size:14px; font-weight:700; font-family:Consolas,monospace; margin:0 0 10px 0;'>{st.session_state.auth_officer_id}</p>
            <p style='color:#9FB3C8; font-size:10px; text-transform:uppercase; letter-spacing:1px; margin:0 0 4px 0;'>Access Level</p>
            <p style='color:#E6EDF3; font-size:13px; font-weight:500; margin:0;'>Tier 2 Admin</p>
        </div>
        """, unsafe_allow_html=True)

        st.markdown("")
        if st.button("Exit Session", key="btn_logout", use_container_width=True):
            log_action(st.session_state.auth_officer_id, "AUTH_LOGOUT", f"officer_id={st.session_state.auth_officer_id}", "SUCCESS")
            st.session_state.authenticated = False
            st.session_state.auth_officer_id = ""
            st.session_state.current_page = "Officer Dashboard"
            st.rerun()


# ============================================================
# RENDER: OFFICER DASHBOARD
# ============================================================
def render_dashboard():
    """Officer dashboard with system overview and stats."""
    officer_id = st.session_state.auth_officer_id

    st.markdown("### Officer Dashboard")
    st.markdown(f"<p style='color:#9FB3C8; font-size:14px; margin-top:-12px;'>Welcome, <b style='color:#2ECC71;'>{officer_id}</b>. Secure KYC verification portal is operational.</p>", unsafe_allow_html=True)
    st.markdown("---")

    # Stats
    stats = get_audit_stats()
    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Active Logs", stats["active"])
    col2.metric("Archived Logs", stats["archived"])
    col3.metric("Total Operations", stats["total"])
    col4.metric("Session", officer_id)

    st.markdown("---")

    # Quick actions
    st.markdown("#### Quick Access")
    qa1, qa2, qa3 = st.columns(3)
    with qa1:
        st.markdown("""
        <div class="bank-card">
            <div class="label">REGISTRATION</div>
            <div class="value" style="font-size:14px; color:#E6EDF3; font-family:Inter,sans-serif !important;">Onboard new customers with encrypted storage and token indexing.</div>
        </div>
        """, unsafe_allow_html=True)
    with qa2:
        st.markdown("""
        <div class="bank-card">
            <div class="label">SECURE SEARCH</div>
            <div class="value" style="font-size:14px; color:#E6EDF3; font-family:Inter,sans-serif !important;">Privacy-preserving identity verification using HMAC token matching.</div>
        </div>
        """, unsafe_allow_html=True)
    with qa3:
        st.markdown("""
        <div class="bank-card">
            <div class="label">AUDIT TRAIL</div>
            <div class="value" style="font-size:14px; color:#E6EDF3; font-family:Inter,sans-serif !important;">Review officer activity logs with automatic archival rotation.</div>
        </div>
        """, unsafe_allow_html=True)

    st.markdown("---")

    # Recent activity
    st.markdown("#### Recent Activity")
    recent = get_audit_logs(limit=5)
    if recent:
        df = pd.DataFrame(recent)
        df = df[["log_id", "timestamp", "officer_id", "action_type", "search_query", "result_status"]]
        df.columns = ["ID", "Timestamp", "Officer", "Action", "Query", "Status"]
        st.dataframe(df, use_container_width=True, hide_index=True)
    else:
        st.info("No activity recorded yet.")


# ============================================================
# RENDER: CUSTOMER REGISTRATION
# ============================================================
def render_registration():
    """Banking form for secure customer registration."""
    officer_id = st.session_state.auth_officer_id

    st.markdown("### Customer Registration")
    st.markdown("<p style='color:#9FB3C8; font-size:14px; margin-top:-12px;'>All customer data is encrypted with AES-256 before storage. No plaintext is written to the database.</p>", unsafe_allow_html=True)
    st.markdown("---")

    col1, col2 = st.columns(2)
    with col1:
        reg_name = st.text_input("Full Name", placeholder="e.g. Priyanka Mandloi", key="reg_name")
        reg_phone = st.text_input("Contact Number", placeholder="e.g. 9876543210 (10 digits)", key="reg_phone")
        reg_dob = st.date_input("Date of Birth", value=None, key="reg_dob")

    with col2:
        reg_pan = st.text_input("PAN Number", placeholder="e.g. ABCDE1234F (strict format)", key="reg_pan")
        reg_address = st.text_input("Residential Address", placeholder="e.g. 123 MG Road, Indore", key="reg_address")

    st.markdown("")

    if st.button("Commit Encrypted Record", key="btn_register", use_container_width=True):
        with st.spinner("Encrypting fields and generating token index..."):
            result = register_customer(
                name=reg_name.strip(),
                phone=reg_phone.strip(),
                pan=reg_pan.strip().upper(),
                address=reg_address.strip(),
                officer_id=officer_id,
            )

        if result["status"] == "success":
            st.markdown(f"""
            <div class="success-commit">
                <h4>Entry Successfully Committed</h4>
                <p>The encrypted record has been indexed in the secure vault.</p>
            </div>
            """, unsafe_allow_html=True)

            st.markdown(f"""
            <div class="bank-card" style="margin-top:16px;">
                <div class="label">GENERATED CUSTOMER ID</div>
                <div class="value" style="color:#2ECC71; font-size:22px;">{result['customer_id']}</div>
                <div class="label">ENCRYPTION STATUS</div>
                <div class="value"><span class="badge-verified">ENCRYPTED AND STORED</span></div>
            </div>
            """, unsafe_allow_html=True)

            if result.get("duplicate_warnings"):
                for dup in result["duplicate_warnings"]:
                    st.markdown(f"""
                    <div class="dup-warning">
                        <h4>Potential Identity Duplication Detected</h4>
                        <p>Multiple similar identity records exist in encrypted index. Match: {dup['existing_name']} ({dup['customer_id']}) — Similarity: {dup['similarity']}%</p>
                    </div>
                    """, unsafe_allow_html=True)

        elif result["status"] == "error":
            for error in result.get("errors", []):
                st.error(error)


# ============================================================
# RENDER: SECURE SEARCH
# ============================================================
def render_search():
    """Privacy-preserving search with encrypted token matching."""
    officer_id = st.session_state.auth_officer_id

    st.markdown("### Secure Customer Search")
    st.markdown("<p style='color:#9FB3C8; font-size:14px; margin-top:-12px;'>Search uses HMAC-SHA256 token matching. The database is never queried in plaintext.</p>", unsafe_allow_html=True)
    st.markdown("---")

    col1, col2 = st.columns(2)
    with col1:
        search_name = st.text_input("Customer Name", placeholder="e.g. Priyanka", key="search_name")
    with col2:
        search_cid = st.text_input("Customer ID (mandatory for exact verification)", placeholder="e.g. CIF00000001", key="search_cid")

    st.markdown("")

    # Search flow info
    st.markdown("""
    <div style='background:#162435; border:1px solid rgba(255,255,255,0.06); border-radius:10px; padding:16px; margin-bottom:16px;'>
        <p style='color:#9FB3C8; font-size:12px; font-weight:600; text-transform:uppercase; letter-spacing:1px; margin:0 0 10px 0;'>Search Flow</p>
        <p style='color:#9FB3C8; margin:0 0 4px 0; font-size:12px;'>1. Name is tokenized and hashed with HMAC-SHA256</p>
        <p style='color:#9FB3C8; margin:0 0 4px 0; font-size:12px;'>2. Token hashes are matched against the encrypted index</p>
        <p style='color:#9FB3C8; margin:0 0 4px 0; font-size:12px;'>3. Customer ID is verified for exact record match</p>
        <p style='color:#9FB3C8; margin:0; font-size:12px;'>4. Only verified records are decrypted with field-level masking</p>
    </div>
    """, unsafe_allow_html=True)

    if st.button("Execute Secure Search", key="btn_search", use_container_width=True):
        if not search_name.strip():
            st.error("Customer name is required to initiate search.")
        else:
            with st.spinner("Executing secure token-based search..."):
                result = secure_search(
                    name=search_name.strip(),
                    customer_id=search_cid.strip() if search_cid else "",
                    officer_id=officer_id,
                )

            if result["status"] == "error":
                if "Rate limit" in result.get("message", ""):
                    st.markdown("""
                    <div class="rate-limit-banner">
                        <p>Security Lock Triggered — Too Many Verification Attempts. Please wait 60 seconds.</p>
                    </div>
                    """, unsafe_allow_html=True)
                else:
                    st.error(result["message"])

            elif result["status"] == "no_match":
                st.warning(result["message"])

            elif result["status"] == "success":
                results = result["results"]

                if results and results[0].get("match_type") == "EXACT":
                    st.markdown("""
                    <div class="verified-banner">
                        <h4>Verified Record Located</h4>
                        <p>The identity has been verified against the encrypted index with Customer ID confirmation.</p>
                    </div>
                    """, unsafe_allow_html=True)
                else:
                    st.markdown(f"""
                    <div class="dup-warning">
                        <h4>Candidate Records Found — {len(results)} Match(es)</h4>
                        <p>Multiple identity records match the search tokens. Provide Customer ID for exact verification.</p>
                    </div>
                    """, unsafe_allow_html=True)

                st.markdown("---")

                for r in results:
                    is_exact = r.get("match_type") == "EXACT"
                    badge_class = "badge-verified" if is_exact else "badge-candidate"
                    badge_text = "VERIFIED" if is_exact else "CANDIDATE"

                    # Backend already returns masked data — display directly
                    display_phone = r.get("phone", "****")
                    display_pan = r.get("pan", "****")
                    display_address = r.get("address", "****")

                    st.markdown(f"""
                    <div class="bank-card">
                        <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:16px;">
                            <span style="color:#E6EDF3; font-size:16px; font-weight:700;">{r['name']}</span>
                            <span class="{badge_class}">{badge_text}</span>
                        </div>
                        <div style="display:grid; grid-template-columns:1fr 1fr; gap:8px 40px;">
                            <div>
                                <div class="label">CUSTOMER ID</div>
                                <div class="value">{r['customer_id']}</div>
                            </div>
                            <div>
                                <div class="label">CONTACT NUMBER</div>
                                <div class="value">{display_phone}</div>
                            </div>
                            <div>
                                <div class="label">PAN NUMBER</div>
                                <div class="value">{display_pan}</div>
                            </div>
                            <div>
                                <div class="label">RESIDENTIAL ADDRESS</div>
                                <div class="value">{display_address}</div>
                            </div>
                        </div>
                    </div>
                    """, unsafe_allow_html=True)


# ============================================================
# RENDER: AUDIT LOGS
# ============================================================
def render_audit_logs():
    """Audit log viewer with pagination and archive controls."""
    st.markdown("### Audit Logs")
    st.markdown("<p style='color:#9FB3C8; font-size:14px; margin-top:-12px;'>Complete audit trail of officer activity. Logs auto-rotate to prevent performance degradation.</p>", unsafe_allow_html=True)
    st.markdown("---")

    stats = get_audit_stats()
    c1, c2, c3 = st.columns(3)
    c1.metric("Active Logs", stats["active"])
    c2.metric("Archived Logs", stats["archived"])
    c3.metric("Total All Time", stats["total"])

    st.markdown("---")

    # Archive button
    col_arc, col_spacer = st.columns([1, 3])
    with col_arc:
        if st.button("Archive Old Logs", key="btn_archive"):
            with st.spinner("Archiving logs..."):
                _rotate_logs_if_needed()
            st.success("Log rotation completed.")
            st.rerun()

    st.markdown("---")

    # Tabs: active / archived
    tab_active, tab_archived = st.tabs(["Active Logs", "Archived Logs"])

    with tab_active:
        all_logs = get_audit_logs(limit=500)

        if not all_logs:
            st.info("No active audit logs recorded yet.")
        else:
            # Pagination: 20 per page
            page_size = 20
            total_pages = max(1, math.ceil(len(all_logs) / page_size))
            page_num = st.session_state.audit_page
            if page_num >= total_pages:
                page_num = 0
                st.session_state.audit_page = 0

            start_idx = page_num * page_size
            end_idx = start_idx + page_size
            page_logs = all_logs[start_idx:end_idx]

            # Map result types for display
            def map_result_type(status):
                if status in ["SUCCESS"]:
                    return "Exact"
                elif status in ["SUCCESS_PARTIAL"]:
                    return "Candidate"
                elif status in ["FAILURE", "RATE_LIMITED", "NO_MATCH", "CID_MISMATCH"]:
                    return "Failed"
                else:
                    return status

            df = pd.DataFrame(page_logs)
            df = df[["timestamp", "officer_id", "search_query", "result_status"]]
            df["result_status"] = df["result_status"].apply(map_result_type)
            df.columns = ["Timestamp", "Officer ID", "Search Query", "Result Type"]
            st.dataframe(df, use_container_width=True, hide_index=True)

            # Pagination controls
            pcol1, pcol2, pcol3 = st.columns([1, 2, 1])
            with pcol1:
                if st.button("Previous", key="btn_prev", disabled=(page_num == 0)):
                    st.session_state.audit_page = max(0, page_num - 1)
                    st.rerun()
            with pcol2:
                st.markdown(f"<p style='text-align:center; color:#9FB3C8; font-size:13px;'>Page {page_num + 1} of {total_pages}</p>", unsafe_allow_html=True)
            with pcol3:
                if st.button("Next", key="btn_next", disabled=(page_num >= total_pages - 1)):
                    st.session_state.audit_page = page_num + 1
                    st.rerun()

    with tab_archived:
        archived = get_archived_logs(limit=200)
        if not archived:
            st.info("No archived logs. Archives are created when active logs exceed the rotation threshold.")
        else:
            st.markdown(f"<p style='color:#9FB3C8; font-size:13px;'>Showing {len(archived)} archived entries.</p>", unsafe_allow_html=True)
            df_arch = pd.DataFrame(archived)
            df_arch = df_arch[["timestamp", "officer_id", "search_query", "result_status"]]
            df_arch.columns = ["Timestamp", "Officer ID", "Search Query", "Result Type"]
            st.dataframe(df_arch, use_container_width=True, hide_index=True)


# ============================================================
# MAIN APP ROUTER
# ============================================================

# Authentication gate
if not st.session_state.authenticated:
    render_login()
    st.stop()

# Render sidebar nav
render_sidebar()

# Route to correct page
page = st.session_state.current_page

if page == "Officer Dashboard":
    render_dashboard()
elif page == "Customer Registration":
    render_registration()
elif page == "Secure Customer Search":
    render_search()
elif page == "Audit Logs":
    render_audit_logs()
