import ipaddress
import base64
from datetime import datetime
from io import BytesIO

import pandas as pd
import streamlit as st
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle

from scanner_module import scan_target
from analyzer import analyze_port, generate_statistics
from Encryption import aes_encrypt, aes_decrypt, des_encrypt, des_decrypt


st.set_page_config(
    page_title="NetSecure | Network Security",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ---------- Dark / red visual theme ----------
st.markdown("""
<style>
:root { color-scheme: dark; }
.stApp {
    background:
      radial-gradient(circle at 85% 0%, rgba(180, 25, 45, .16), transparent 28%),
      linear-gradient(135deg, #090a0e 0%, #101116 55%, #0b0c11 100%);
    color: #f4f4f5;
}
[data-testid="stHeader"] { background: rgba(8,9,13,.88); }
[data-testid="stSidebar"] {
    background: linear-gradient(180deg, #111218 0%, #0a0b10 100%);
    border-right: 1px solid #292a33;
}
h1, h2, h3 { color: #fafafa !important; letter-spacing: -.3px; }
h1 { font-weight: 800 !important; }
p, label, .stMarkdown { color: #d4d4d8; }
small, [data-testid="stCaptionContainer"] { color: #a1a1aa !important; }
.stTabs [data-baseweb="tab-list"] {
    gap: 8px; border-bottom: 1px solid #30313a;
}
.stTabs [data-baseweb="tab"] {
    background: #171820; border: 1px solid #30313a;
    border-radius: 10px 10px 0 0; color: #c7c7ce;
    padding: 12px 18px; font-weight: 650;
}
.stTabs [aria-selected="true"] {
    background: #32151c !important; color: #fff !important;
    border-color: #a51f35 !important;
}
.stButton > button, .stDownloadButton > button {
    background: linear-gradient(135deg, #b91f3b, #801629);
    color: white; border: 1px solid #d13a52; border-radius: 10px;
    font-weight: 700; padding: .55rem 1rem;
}
.stButton > button:hover, .stDownloadButton > button:hover {
    background: #d12b48; border-color: #f05b70; color: white;
}
div[data-testid="stTextInput"] input, div[data-testid="stTextArea"] textarea,
div[data-baseweb="select"] > div {
    background: #15161d !important; color: #f4f4f5 !important;
    border: 1px solid #393a45 !important; border-radius: 9px !important;
}
[data-testid="stMetric"] {
    background: linear-gradient(145deg, #191a22, #121319);
    border: 1px solid #30313b; border-left: 4px solid #a51f35;
    padding: 15px 17px; border-radius: 12px;
}
[data-testid="stMetricLabel"] { color: #b8b8c1 !important; }
[data-testid="stMetricValue"] { color: #fff !important; }
[data-testid="stDataFrame"] {
    border: 1px solid #30313b; border-radius: 10px; overflow: hidden;
}
hr { border-color: #30313b !important; }
div[data-testid="stAlert"] { border-radius: 10px; }
.nexus-hero {
    padding: 25px 28px; border-radius: 18px; margin-bottom: 22px;
    background: linear-gradient(110deg, rgba(123,20,39,.40), rgba(25,26,35,.96) 58%);
    border: 1px solid #61202d; box-shadow: 0 12px 35px rgba(0,0,0,.22);
}
.nexus-kicker { color: #f06a7d; font-size: .78rem; font-weight: 800; letter-spacing: 2px; }
.nexus-title { color: #fff; font-size: 2rem; font-weight: 850; margin: 5px 0; }
.nexus-sub { color: #c4c4cc; font-size: .96rem; }
.section-note {
    background: #171820; border: 1px solid #30313b; border-radius: 10px;
    padding: 12px 15px; color: #c9c9d1; margin: 8px 0 16px 0;
}
.risk-row { margin: 13px 0 17px 0; }
.risk-label { display:flex; justify-content:space-between; color:#e4e4e7; font-size:.92rem; margin-bottom:7px; }
.risk-track { background:#292a33; height:13px; border-radius:20px; overflow:hidden; }
.risk-fill { height:13px; border-radius:20px; }
.finding-card {
    background: #171820; border: 1px solid #30313b; border-radius: 12px;
    padding: 15px 17px; margin: 10px 0;
}
.finding-head { display:flex; justify-content:space-between; gap:12px; align-items:center; }
.risk-pill { padding:4px 10px; border-radius:20px; font-size:.78rem; font-weight:800; }
.footer-note { color:#777985; font-size:.78rem; text-align:center; padding:20px 0 5px 0; }
</style>
""", unsafe_allow_html=True)


def init_state():
    defaults = {
        "scan_result": None,
        "findings": [],
        "scan_target": "",
        "scan_time": "",
        "crypto_result": None
    }
    for key, value in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = value

init_state()

st.markdown("""
<div class="nexus-hero">
  <div class="nexus-kicker">NETWORK DEFENSE • VISIBILITY • DATA PROTECTION</div>
  <div class="nexus-title">🛡️ NetSecure </div>
  <div class="nexus-sub">Integrated Network Security System — scan, understand risks, protect messages, and export a report.</div>
</div>
""", unsafe_allow_html=True)

tab_scan, tab_analysis, tab_crypto, tab_report = st.tabs([
    "🌐  Network Scan",
    "📊  Security Analysis",
    "🔐  Data Protection",
    "📄  PDF Report"
])


def build_pdf(target, scan_result, findings, scan_time):
    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, rightMargin=30, leftMargin=30,
                            topMargin=35, bottomMargin=35)
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("NetSecureTitle", parent=styles["Title"],
                                  textColor=colors.HexColor("#9f1932"), alignment=TA_CENTER)
    story = [
        Paragraph("NetSecure — Network Security Report", title_style),
        Spacer(1, 12),
        Paragraph(f"<b>Target IP:</b> {target}", styles["Normal"]),
        Paragraph(f"<b>Scan Date:</b> {scan_time}", styles["Normal"]),
        Paragraph(f"<b>Detected OS:</b> {scan_result.get('os', 'Unknown')}", styles["Normal"]),
        Spacer(1, 16),
        Paragraph("Security Summary", styles["Heading2"])
    ]
    stats = generate_statistics(findings)
    summary_data = [
        ["Total Findings", "High", "Medium", "Low", "Unknown"],
        [str(len(findings)), str(stats["High"]), str(stats["Medium"]),
         str(stats["Low"]), str(stats["Unknown"])]
    ]
    summary = Table(summary_data, repeatRows=1)
    summary.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#35131c")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), .5, colors.HexColor("#b8aab0")),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("PADDING", (0, 0), (-1, -1), 7)
    ]))
    story.extend([summary, Spacer(1, 16), Paragraph("Open Ports & Findings", styles["Heading2"])])
    if findings:
        table_data = [["Port", "Service", "Version", "Risk", "Problem", "Recommendation"]]
        for item in findings:
            table_data.append([
                str(item.get("port", "")), str(item.get("service", "")),
                str(item.get("version", "")), str(item.get("risk", "")),
                Paragraph(str(item.get("problem", "")), styles["BodyText"]),
                Paragraph(str(item.get("recommendation", "")), styles["BodyText"])
            ])
        table = Table(table_data, repeatRows=1, colWidths=[32, 48, 67, 42, 145, 155])
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#35131c")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), .4, colors.grey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("FONTSIZE", (0, 0), (-1, -1), 7),
            ("PADDING", (0, 0), (-1, -1), 5)
        ]))
        story.append(table)
    else:
        story.append(Paragraph("No open ports or findings were returned.", styles["Normal"]))
    story.extend([
        Spacer(1, 18),
        Paragraph("Note: Automated findings are indicators and should be manually verified. "
                  "Only scan systems you own or have explicit permission to test.", styles["Italic"])
    ])
    doc.build(story)
    buffer.seek(0)
    return buffer.getvalue()


with tab_scan:
    st.subheader("Network Scanning")
    st.markdown('<div class="section-note">Enter an IP address you own or are authorized to test. Nmap will identify reachable open ports and detected services.</div>', unsafe_allow_html=True)
    c1, c2 = st.columns([3, 1])
    with c1:
        target = st.text_input("Target IP address", value="127.0.0.1", placeholder="Example: 192.168.1.10")
    with c2:
        st.write("")
        st.write("")
        start_scan = st.button("▶  Start scan", type="primary", use_container_width=True)

    if start_scan:
        try:
            ipaddress.ip_address(target.strip())
            with st.spinner(f"Scanning {target.strip()}..."):
                result = scan_target(target.strip())
            if "error" in result:
                st.session_state.scan_result = None
                st.session_state.findings = []
                st.error(result["error"])
            else:
                findings = []
                for port_info in result.get("ports", []):
                    if port_info.get("state") == "open":
                        item = analyze_port(port_info)
                        item["ip_address"] = result.get("ip", target.strip())
                        findings.append(item)
                st.session_state.scan_result = result
                st.session_state.findings = findings
                st.session_state.scan_target = result.get("ip", target.strip())
                st.session_state.scan_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                st.success("Scan completed. Results are ready.")
        except ValueError:
            st.error("Enter a valid IPv4 or IPv6 address.")

    if st.session_state.scan_result:
        result = st.session_state.scan_result
        st.divider()
        a, b, c = st.columns(3)
        a.metric("Target", st.session_state.scan_target)
        b.metric("Open ports", len(result.get("ports", [])))
        c.metric("Detected OS", result.get("os", "Unknown"))
        if result.get("ports"):
            st.markdown("#### Discovered open ports")
            st.dataframe(pd.DataFrame(result["ports"]), use_container_width=True, hide_index=True)
        else:
            st.info("Nmap did not report any open ports for this target.")


with tab_analysis:
    st.subheader("Security Analysis")
    st.markdown('<div class="section-note">This section explains what the scan found. Risk levels are based on the project security rules; “Unknown” means no specific rule is configured for that port, not that the port is confirmed safe.</div>', unsafe_allow_html=True)
    if not st.session_state.scan_result:
        st.info("Run a network scan first. The analysis will appear here.")
    else:
        findings = st.session_state.findings
        stats = generate_statistics(findings)
        total = len(findings)
        cols = st.columns(4)
        metric_info = [
            ("High risk", stats["High"]),
            ("Medium risk", stats["Medium"]),
            ("Low risk", stats["Low"]),
            ("Needs review", stats["Unknown"])
        ]
        for col, (label, value) in zip(cols, metric_info):
            col.metric(label, value)

        st.markdown("#### Risk distribution")
        st.caption("Each bar shows how many detected open ports fall into that risk category.")
        palette = {
            "High": "#e04455",
            "Medium": "#e6a23c",
            "Low": "#36a879",
            "Unknown": "#8b91a1"
        }
        for risk in ["High", "Medium", "Low", "Unknown"]:
            count = stats[risk]
            pct = (count / total * 100) if total else 0
            width = max(pct, 0)
            st.markdown(f"""
            <div class="risk-row">
              <div class="risk-label"><span><b>{risk}</b></span><span>{count} port(s) · {pct:.0f}%</span></div>
              <div class="risk-track"><div class="risk-fill" style="width:{width}%;background:{palette[risk]};"></div></div>
            </div>
            """, unsafe_allow_html=True)

        if findings:
            st.markdown("#### Findings and recommendations")
            for item in findings:
                risk = item.get("risk", "Unknown")
                color = palette.get(risk, palette["Unknown"])
                st.markdown(f"""
                <div class="finding-card">
                  <div class="finding-head">
                    <div><b>Port {item.get('port')} / {item.get('service')}</b>
                    <span style="color:#a1a1aa"> · {item.get('version', 'Unknown')}</span></div>
                    <span class="risk-pill" style="background:{color}22;color:{color};border:1px solid {color}66">{risk.upper()}</span>
                  </div>
                  <p style="margin:12px 0 5px 0"><b>Potential issue:</b> {item.get('problem', '')}</p>
                  <p style="margin:0"><b>Recommendation:</b> {item.get('recommendation', '')}</p>
                </div>
                """, unsafe_allow_html=True)
            with st.expander("View findings as a table"):
                st.dataframe(pd.DataFrame(findings), use_container_width=True, hide_index=True)
        else:
            st.success("No open ports or security findings were returned in this scan.")


with tab_crypto:
    st.subheader("Data Protection")
    st.markdown('<div class="section-note">Encrypt a message and then decrypt it using the same generated secret key. AES is recommended for real protection; DES is provided for learning and comparison only.</div>', unsafe_allow_html=True)
    algorithm = st.selectbox("Encryption algorithm", ["AES", "DES"], help="AES is modern. DES is outdated and insecure.")
    message = st.text_area("Message to encrypt", placeholder="Type your message here...", height=120)
    if st.button("🔒  Encrypt message", type="primary"):
        if not message:
            st.warning("Please enter a message first.")
        else:
            try:
                encrypted, key = aes_encrypt(message) if algorithm == "AES" else des_encrypt(message)
                st.session_state.crypto_result = {
                    "algorithm": algorithm, "encrypted": encrypted, "key": key
                }
                st.success(f"{algorithm} encryption completed.")
            except Exception as exc:
                st.error(f"Encryption failed: {exc}")

    crypto = st.session_state.get("crypto_result")
    if crypto and crypto["algorithm"] == algorithm:
        st.markdown("#### Encryption output")
        st.text_area("Encrypted text (Base64)", value=crypto["encrypted"], height=100)
        key_b64 = base64.b64encode(crypto["key"]).decode("utf-8")
        st.text_input("Secret key (Base64) — keep private", value=key_b64)
        if st.button("🔓  Decrypt message"):
            try:
                decrypted = aes_decrypt(crypto["encrypted"], crypto["key"]) if algorithm == "AES" else des_decrypt(crypto["encrypted"], crypto["key"])
                st.success("Decryption successful.")
                st.text_area("Original message", value=decrypted, height=90)
            except Exception as exc:
                st.error(f"Decryption failed: {exc}")


with tab_report:
    st.subheader("PDF Security Report")
    st.markdown('<div class="section-note">Create a shareable PDF containing the latest scan summary, detected open ports, risk levels, and recommendations.</div>', unsafe_allow_html=True)
    if not st.session_state.scan_result:
        st.info("Run a network scan first. The PDF report is generated from the latest scan.")
    else:
        st.write(f"**Target:** `{st.session_state.scan_target}`")
        st.write(f"**Scan date:** {st.session_state.scan_time}")
        pdf_bytes = build_pdf(st.session_state.scan_target, st.session_state.scan_result,
                              st.session_state.findings, st.session_state.scan_time)
        st.download_button(
            "⬇  Download PDF report", data=pdf_bytes,
            file_name="Net_Security_Report.pdf",
            mime="application/pdf", type="primary"
        )

st.markdown('<div class="footer-note">NetSecure · Educational project · Scan only authorized systems</div>', unsafe_allow_html=True)
