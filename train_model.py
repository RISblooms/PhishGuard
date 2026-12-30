import csv
import re
from collections import Counter
from pathlib import Path

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

DATA_FILE = Path(__file__).with_name("emails.csv")
MODEL_FILE = Path(__file__).with_name("phishing_model.joblib")
EXPECTED_LABELS = {"phishing", "safe"}
RISK_WORDS = [
    "urgent", "verify", "password", "suspended", "locked", "otp",
    "bank details", "click here", "immediate", "claim", "winner",
    "card number", "confirm", "account closure",
]


def add_indicators(subject, body):
    text = f"{subject} {body}"
    url_count = len(re.findall(r"https?://\S+|www\.\S+", text, re.IGNORECASE))
    lower = text.lower()
    keyword_count = sum(1 for word in RISK_WORDS if word in lower)
    indicators = []
    if url_count:
        indicators.append("URL_PRESENT")
    if url_count > 1:
        indicators.append("MULTIPLE_URLS")
    if keyword_count:
        indicators.append("RISK_KEYWORDS_PRESENT")
    if keyword_count >= 3:
        indicators.append("MANY_RISK_KEYWORDS")
    return text + " " + " ".join(indicators)


def load_dataset():
    if not DATA_FILE.exists():
        raise SystemExit(f"Dataset not found: {DATA_FILE}")

    texts, labels = [], []
    with DATA_FILE.open(newline="", encoding="utf-8-sig") as csvfile:
        reader = csv.DictReader(csvfile)
        required = {"subject", "body", "label"}
        if not reader.fieldnames or not required.issubset(reader.fieldnames):
            raise SystemExit(
                "CSV must contain these columns: subject, body, label. "
                f"Found: {reader.fieldnames}"
            )

        for line_number, row in enumerate(reader, start=2):
            label = (row.get("label") or "").strip().lower()
            subject = (row.get("subject") or "").strip()
            body = (row.get("body") or "").strip()
            if label not in EXPECTED_LABELS:
                raise SystemExit(
                    f"Invalid label on CSV line {line_number}: {label!r}. "
                    "Only 'phishing' and 'safe' are allowed. Check CSV formatting."
                )
            if not subject and not body:
                raise SystemExit(f"Both subject and body are empty on CSV line {line_number}.")
            texts.append(add_indicators(subject, body))
            labels.append(label)

    counts = Counter(labels)
    if set(counts) != EXPECTED_LABELS:
        raise SystemExit("Dataset must contain both 'phishing' and 'safe' labels.")
    if min(counts.values()) < 2:
        raise SystemExit("At least two examples per class are needed for a stratified split.")
    return texts, labels, counts


def make_model():
    return Pipeline([
        ("tfidf", TfidfVectorizer(ngram_range=(1, 2), stop_words="english")),
        ("classifier", LogisticRegression(max_iter=1000, class_weight="balanced")),
    ])


def main():
    texts, labels, counts = load_dataset()
    print("Dataset distribution:")
    print(dict(counts))
    print("\nPHISHING EMAIL DETECTION MODEL")
    print("=" * 42)

    X_train, X_test, y_train, y_test = train_test_split(
        texts, labels, test_size=0.30, random_state=42, stratify=labels
    )

    evaluation_model = make_model()
    evaluation_model.fit(X_train, y_train)
    predictions = evaluation_model.predict(X_test)

    print(f"Training examples: {len(X_train)}")
    print(f"Test examples: {len(X_test)}")
    print(f"Accuracy on this small demonstration split: {accuracy_score(y_test, predictions):.2%}")
    print("\nClassification report:")
    print(classification_report(y_test, predictions, labels=["phishing", "safe"], zero_division=0))
    print("Confusion matrix (labels: phishing, safe):")
    print(confusion_matrix(y_test, predictions, labels=["phishing", "safe"]))

    # After the holdout evaluation, train the deployable model on all available examples.
    final_model = make_model()
    final_model.fit(texts, labels)
    joblib.dump(final_model, MODEL_FILE)
    print(f"\nFinal model trained on all {len(texts)} examples and saved to: {MODEL_FILE.name}")
    print("Warning: 20 examples are only a demonstration dataset; this score is not a reliable estimate of real-world performance.")


if __name__ == "__main__":
    main()
