# Phishing Email Detector

A Python machine-learning demonstration that classifies pasted email text as
`phishing` or `safe`. It uses a TF-IDF text vectorizer and Logistic Regression
pipeline saved in `phishing_model.joblib`.

## Features

- Browser-based interface built with Streamlit
- Email subject and body analysis
- URL and configured risk-keyword indicators
- Prediction using the saved scikit-learn model

## Project files

- `train_model.py` — trains and evaluates the model
- `predict_email.py` — terminal-based prediction interface
- `app.py` — Streamlit web interface
- `emails.csv` — demonstration training dataset
- `phishing_model.joblib` — trained model required to run the app
- `requirements.txt` — Python dependencies

## Run locally

1. Install Python.
2. Open a terminal in this project folder.
3. (Recommended) Create and activate a virtual environment.
4. Install dependencies:

   ```bash
   pip install -r requirements.txt
   ```

5. If you need to train the model, run:

   ```bash
   python train_model.py
   ```

6. Start the website:

   ```bash
   streamlit run app.py
   ```

Streamlit will show a local address, usually `http://localhost:8501`.
Open that address in your browser.

## Important limitations

This is an educational prototype, not a production-grade email security
service. Its performance depends on the quality and size of its training data.
A `safe` prediction does not prove that an email is legitimate, and a
`phishing` prediction can be a false alarm. Do not rely on this tool alone
to make security decisions. The app does not connect to an inbox or inspect
the real destination or reputation of URLs.

## GitHub

Commit the source files and documentation. Do not upload your `.venv/`,
`__pycache__/`, or local IDE settings. Only include the model and dataset if
you are permitted to share them and they contain no private information.
