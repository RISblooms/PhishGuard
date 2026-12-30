import re
from datetime import datetime

import joblib
import streamlit as st

# ---------------------------------------------------------
# Phishing Email Detector - Streamlit web application
# The feature engineering below MUST match train_model.py.
# ---------------------------------------------------------
st.set_page_config(
    page_title="PhishGuard | Email Security",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

MODEL_PATH = "phishing_model.joblib"

RISK_WORDS = [
    "urgent", "verify", "password", "suspended", "locked", "otp",
    "bank details", "click here", "immediate", "claim", "winner",
    "card number", "confirm", "account closure",
]

URL_PATTERN = re.compile(r"https?://[^\s<>\"']+|www\.[^\s<>\"']+", re.IGNORECASE)


def add_indicators(subject: str, body: str) -> tuple[str, int, list[str]]:
    """Keep this logic identical to train_model.py."""
    text = f"{subject} {body}"
    urls = URL_PATTERN.findall(text)
    lower = text.lower()
    matched_words = [word for word in RISK_WORDS if word in lower]

    indicators = []
    if len(urls) > 0:
        indicators.append("URL_PRESENT")
    if len(urls) > 1:
        indicators.append("MULTIPLE_URLS")
    if matched_words:
        indicators.append("RISK_KEYWORDS_PRESENT")
    if len(matched_words) >= 3:
        indicators.append("MANY_RISK_KEYWORDS")

    return text + " " + " ".join(indicators), len(urls), matched_words


def risk_band(score: int) -> tuple[str, str]:
    if score >= 65:
        return "High", "danger"
    if score >= 35:
        return "Medium", "warning"
    return "Low", "success"


@st.cache_resource
def load_model():
    return joblib.load(MODEL_PATH)


# ------------------------- Styling -------------------------
st.markdown(
    """
    <style>
    @import url('https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700&family=Space+Grotesk:wght@500;600;700&display=swap');

    :root { color-scheme: dark; }
    .stApp {
        background:
          radial-gradient(ellipse at 12% 0%, rgba(93, 39, 71, .30), transparent 34%),
          radial-gradient(ellipse at 90% 8%, rgba(35, 83, 132, .22), transparent 32%),
          #080d18;
        color: #edf2fb;
        font-family: 'DM Sans', sans-serif;
    }
    [data-testid="stHeader"] { background: rgba(8,13,24,.88); }
    [data-testid="stSidebar"] {
        background: linear-gradient(180deg, #101827 0%, #0b1220 100%);
        border-right: 1px solid rgba(148,163,184,.15);
    }
    .block-container { max-width: 1200px; padding-top: 2rem; padding-bottom: 3rem; }
    h1, h2, h3 { font-family: 'Space Grotesk', sans-serif !important; color: #f5f7ff !important; }
    p, label, [data-testid="stMarkdownContainer"] { color: #c5cede; }
    .hero {
        padding: 26px 28px; border: 1px solid rgba(148,163,184,.18);
        border-radius: 22px; margin-bottom: 22px;
        background: linear-gradient(115deg, rgba(92,35,65,.38), rgba(21,44,73,.52));
        box-shadow: 0 18px 55px rgba(0,0,0,.22);
    }
    .eyebrow { color:#f0a5bd; font-size: .76rem; letter-spacing: .18em; font-weight:700; text-transform:uppercase; }
    .hero-title { font-family:'Space Grotesk',sans-serif; font-size: clamp(2rem,4vw,3.1rem); line-height:1.1; font-weight:700; color:#fff; margin:.45rem 0; }
    .hero-sub { color:#bdc9da; font-size:1rem; max-width:720px; }
    .metric-card, .panel {
        background: linear-gradient(145deg, rgba(20,31,49,.96), rgba(13,21,35,.96));
        border: 1px solid rgba(148,163,184,.16); border-radius:18px;
        padding:18px 20px; height:100%;
    }
    .metric-label { color:#94a3b8; font-size:.78rem; text-transform:uppercase; letter-spacing:.1em; }
    .metric-value { color:#f8fafc; font-family:'Space Grotesk',sans-serif; font-size:1.8rem; font-weight:700; margin-top:5px; }
    .muted { color:#91a0b6; font-size:.88rem; }
    .stTextInput input, .stTextArea textarea {
        background:#0d1727 !important; color:#eef4ff !important;
        border:1px solid #2a3b55 !important; border-radius:12px !important;
    }
    .stTextInput input:focus, .stTextArea textarea:focus { border-color:#bd5577 !important; box-shadow:0 0 0 1px #bd5577 !important; }
    .stButton > button {
        background:linear-gradient(100deg,#a83258,#315f9c) !important;
        color:white !important; border:0 !important; border-radius:12px !important;
        padding:.72rem 1.2rem !important; font-weight:700 !important;
        min-height:46px; transition:all .2s ease;
    }
    .stButton > button:hover { filter:brightness(1.14); transform:translateY(-1px); }
    div[data-testid="stAlert"] { border-radius:14px; }
    .result-phish { border:1px solid rgba(248,113,113,.42); background:rgba(127,29,29,.19); border-radius:16px; padding:18px; }
    .result-safe { border:1px solid rgba(52,211,153,.35); background:rgba(6,78,59,.18); border-radius:16px; padding:18px; }
    .pill { display:inline-block; border-radius:999px; padding:5px 11px; font-size:.75rem; font-weight:700; margin:3px 5px 3px 0; background:#26364e; color:#dce8fa; }
    hr { border-color:rgba(148,163,184,.15) !important; }
    footer { visibility:hidden; }
    </style>
    """,
    unsafe_allow_html=True,
)

# ------------------------- Sidebar -------------------------
with st.sidebar:
    st.markdown("## 🛡️ PHISHGUARD")
    st.caption("EMAIL THREAT ANALYSIS")
    st.markdown("---")
    page = st.radio("WORKSPACE", ["Email Scanner", "Scan History", "About Project"], label_visibility="visible")
    st.markdown("---")
    st.markdown("**SYSTEM STATUS**")
    try:
        model = load_model()
        st.success("ML model loaded")
    except Exception as exc:
        model = None
        st.error("Model unavailable")
        st.caption(f"Details: {exc}")
    st.markdown("---")
    st.caption("Prototype • Local processing • No inbox connection")

# ------------------------- Header -------------------------
st.markdown(
    """
    <div class="hero">
      <div class="eyebrow">AI-POWERED EMAIL SECURITY</div>
      <div class="hero-title">Phishing Email Detector</div>
      <div class="hero-sub">Inspect suspicious email text, identify warning signs, and review the machine-learning prediction before you interact with a message.</div>
    </div>
    """,
    unsafe_allow_html=True,
)

if page == "Email Scanner":
    st.markdown("### Scan an email")
    st.markdown('<p class="muted">Paste the subject and message content below. Do not open links or attachments to test them.</p>', unsafe_allow_html=True)

    with st.form("email_scan_form", clear_on_submit=False):
        subject = st.text_input("EMAIL SUBJECT", placeholder="e.g. Action required: verify your account")
        sender = st.text_input("SENDER ADDRESS (OPTIONAL)", placeholder="e.g. security@example.com")
        body = st.text_area(
            "EMAIL BODY",
            height=210,
            placeholder="Paste the email message here...",
        )
        submitted = st.form_submit_button("🔍  ANALYZE EMAIL", use_container_width=True)

    if submitted:
        if not subject.strip() and not body.strip():
            st.warning("Enter an email subject or body before scanning.")
        elif model is None:
            st.error("The model could not be loaded. Confirm that phishing_model.joblib is in the same folder as app.py.")
        else:
            model_text, url_count, matched_words = add_indicators(subject, body)
            try:
                prediction = str(model.predict([model_text])[0]).strip().lower()
                classes = list(getattr(model, "classes_", []))
                probabilities = None
                if hasattr(model, "predict_proba"):
                    probabilities = model.predict_proba([model_text])[0]
                confidence = None
                if probabilities is not None and prediction in classes:
                    confidence = float(probabilities[classes.index(prediction)]) * 100

                # Transparent heuristic score: separate from model confidence.
                risk_score = 0
                risk_score += min(url_count * 18, 36)
                risk_score += min(len(matched_words) * 9, 45)
                if re.search(r"\b(urgent|immediately|within 24 hours|account suspended|account locked)\b", (subject + " " + body).lower()):
                    risk_score += 12
                if sender and re.search(r"\d{4,}|[._-]{2,}", sender.split("@")[0] if "@" in sender else sender):
                    risk_score += 7
                risk_score = min(risk_score, 100)
                band, _ = risk_band(risk_score)

                st.markdown("---")
                st.markdown("### Analysis report")
                left, right, third = st.columns(3)
                left.markdown(f'<div class="metric-card"><div class="metric-label">MODEL PREDICTION</div><div class="metric-value">{prediction.upper()}</div><div class="muted">Text classification result</div></div>', unsafe_allow_html=True)
                right.markdown(f'<div class="metric-card"><div class="metric-label">HEURISTIC RISK SCORE</div><div class="metric-value">{risk_score}/100</div><div class="muted">{band} indicator score</div></div>', unsafe_allow_html=True)
                conf_text = f"{confidence:.1f}%" if confidence is not None else "Unavailable"
                third.markdown(f'<div class="metric-card"><div class="metric-label">MODEL CONFIDENCE</div><div class="metric-value">{conf_text}</div><div class="muted">Not a guarantee of correctness</div></div>', unsafe_allow_html=True)

                if prediction == "phishing":
                    st.markdown('<div class="result-phish"><h3>⚠️ Potential phishing email</h3><p>This model classified the message as phishing. Do not click links, open attachments, or share passwords, OTPs, or financial information. Verify through the organization’s official website or a known contact method.</p></div>', unsafe_allow_html=True)
                elif prediction == "safe":
                    st.markdown('<div class="result-safe"><h3>✓ Model classified this email as safe</h3><p>This is not proof that the email is legitimate. Check the sender and verify unexpected requests independently.</p></div>', unsafe_allow_html=True)
                else:
                    st.warning(f"Unexpected model label: {prediction}")

                st.markdown("#### Indicators found")
                c1, c2, c3 = st.columns(3)
                c1.metric("URLs detected", url_count)
                c2.metric("Risk words matched", len(matched_words))
                c3.metric("Sender supplied", "Yes" if sender.strip() else "No")
                if matched_words:
                    st.markdown(" ".join(f'<span class="pill">{word}</span>' for word in matched_words), unsafe_allow_html=True)
                if url_count:
                    st.warning("One or more URLs appear in the text. This prototype does not visit or check the reputation of those URLs.")
                if not matched_words and not url_count:
                    st.info("No configured URL or risk-word indicators were found. This does not establish that the email is safe.")

                record = {
                    "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "subject": subject[:100] or "(no subject)",
                    "prediction": prediction.upper(),
                    "risk_score": risk_score,
                    "confidence": conf_text,
                    "urls": url_count,
                }
                if "scan_history" not in st.session_state:
                    st.session_state.scan_history = []
                st.session_state.scan_history.insert(0, record)
                st.session_state.scan_history = st.session_state.scan_history[:30]

            except Exception as exc:
                st.error(f"Prediction failed: {exc}")

    st.markdown("---")
    st.markdown("### Quick test samples")
    st.caption("Use these sample messages to demonstrate the interface. They are examples, not a benchmark.")
    sample1, sample2 = st.columns(2)
    with sample1:
        st.markdown('<div class="panel"><b>⚠️ Suspicious-style example</b><p class="muted">Urgent account verification message with a link.</p></div>', unsafe_allow_html=True)
        if st.button("Load phishing example", use_container_width=True):
            st.session_state["sample_subject"] = "Your account is suspended"
            st.session_state["sample_body"] = "Your bank account is locked. Verify your password immediately by clicking http://fake.test"
            st.rerun()
    with sample2:
        st.markdown('<div class="panel"><b>✉️ Routine-style example</b><p class="muted">Order status notification.</p></div>', unsafe_allow_html=True)
        if st.button("Load safe example", use_container_width=True):
            st.session_state["sample_subject"] = "Your order has been shipped"
            st.session_state["sample_body"] = "Thank you for shopping with us. Your order has been shipped and will arrive soon."
            st.rerun()

elif page == "Scan History":
    st.markdown("### Recent scan history")
    history = st.session_state.get("scan_history", [])
    if not history:
        st.info("No scans in this session yet. Run an email scan to see results here.")
    else:
        st.dataframe(history, use_container_width=True, hide_index=True)
        csv_data = "Time,Subject,Prediction,Risk score,Model confidence,URLs\n" + "\n".join(
            ",".join('"' + str(row[key]).replace('"', '""') + '"' for key in ["time", "subject", "prediction", "risk_score", "confidence", "urls"])
            for row in history
        )
        st.download_button("⬇️ Download scan history (CSV)", csv_data, "phishing_scan_history.csv", "text/csv")
        if st.button("Clear session history"):
            st.session_state.scan_history = []
            st.rerun()

else:
    st.markdown("### About this project")
    st.markdown(
        """
        **Phishing Email Detector** is an educational cybersecurity prototype.

        **How it works**
        1. The user pastes an email subject and body.
        2. The app adds the same URL and keyword indicators used during model training.
        3. A saved TF-IDF + Logistic Regression pipeline classifies the text.
        4. The app displays the prediction, model probability (when supported), and separate rule-based indicators.

        **Technology**
        - Python
        - Streamlit
        - scikit-learn (TF-IDF + Logistic Regression)
        - Joblib

        **Important limitations**
        - The current demonstration dataset is very small (20 sample emails).
        - A displayed model probability is not a verified real-world confidence guarantee.
        - The heuristic risk score is a transparent indicator count, not a calibrated probability.
        - The app does not connect to an inbox, inspect attachments, visit URLs, or verify sender identity.
        - A “safe” result does not guarantee that a message is legitimate.
        """
    )

st.markdown("---")
st.markdown(
    '<p class="muted" style="text-align:center">PHISHGUARD • Student cybersecurity project • Use as a warning aid, not as the only security decision tool.</p>',
    unsafe_allow_html=True,
)
