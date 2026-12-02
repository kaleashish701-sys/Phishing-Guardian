# PhishingGuard — Phishing Risk Awareness Scanner

A defensive, educational Streamlit application that checks suspicious URL structure and pasted email/SMS text for common phishing indicators.

## Features
- URL structure scanner (does not open/fetch the destination)
- Email/SMS text scanner
- Explainable heuristic score and Low/Medium/High risk bands
- Session-only scan history and CSV export
- Dark cybersecurity dashboard interface
- Built-in harmless demonstration samples

## Run locally
```bash
pip install -r requirements.txt
streamlit run app.py
```

## Deploy on Streamlit Community Cloud
1. Create a **public** GitHub repository.
2. Upload `app.py`, `detector.py`, `requirements.txt`, and `README.md`.
3. On https://share.streamlit.io choose **Create app**.
4. Select your repository, branch `main`, and main file `app.py`.
5. Deploy.

## Important limitations
This is a rule-based academic prototype, not a trained ML model, antivirus, browser extension, or live threat-intelligence service. It never visits the submitted URL. A low score does not prove a link/message is safe. Do not submit real passwords, OTPs, banking information or private messages without permission.

## Tests
Run:
```bash
python -m unittest discover -s tests -v
```
