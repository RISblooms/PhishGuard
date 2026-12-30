import re
from pathlib import Path
import joblib

MODEL_FILE = Path(__file__).with_name("phishing_model.joblib")
if not MODEL_FILE.exists():
    raise SystemExit("Model not found. Run: python train_model.py")

model = joblib.load(MODEL_FILE)

subject = input("Email subject: ")
body = input("Paste the email text (do not open links or attachments): ")

text = f"{subject} {body}"
url_count = len(re.findall(r"https?://\S+|www\.\S+", text, re.IGNORECASE))
risk_words = [
    "urgent", "verify", "password", "suspended", "locked", "otp",
    "bank details", "click here", "immediate", "claim", "winner",
    "card number", "confirm", "account closure"
]
lower = text.lower()
keyword_count = sum(1 for word in risk_words if word in lower)
indicators = []
if url_count:
    indicators.append(" URL_PRESENT")
if url_count > 1:
    indicators.append(" MULTIPLE_URLS")
if keyword_count:
    indicators.append(" RISK_KEYWORDS_PRESENT")
if keyword_count >= 3:
    indicators.append(" MANY_RISK_KEYWORDS")

prepared_text = text + " " + " ".join(indicators)
prediction = model.predict([prepared_text])[0]

print("\nPrediction:", prediction.upper())
print("URLs detected:", url_count)
print("Risk keyword matches:", keyword_count)
print("Reminder: this is a demo model and can make mistakes.")
