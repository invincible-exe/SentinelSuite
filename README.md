<<<<<<< HEAD
# SentinelSuite
=======
# 🛡️ Cyber Safety Toolkit

A small Streamlit app for everyday security hygiene: check how strong a password
is, fingerprint a file with cryptographic hashes, and practise spotting phishing
attempts. Everything runs locally in your browser session — no data is stored or
sent anywhere.

## Features

### 🔑 Password Strength

- Scores a password 0–100 with a strength label, an entropy estimate in bits,
  and a crack-time estimate (offline attacker at 10 billion guesses/second).
- Requirement checklist: length, case mix, digits, symbols.
- Penalties for common passwords, personal information (your name, username,
  email, company — you can supply these), repeated characters, sequences,
  keyboard walks, and year fragments.
- Personalised, prioritised feedback.

### 📁 File Hash

- Generates `SHA-256`, `SHA-512`, `SHA-1`, `MD5` and `BLAKE2b` digests for any
  uploaded file, hashed in memory.
- Shows file name, size and extension alongside the digests.
- Verifies a file against a published hash — pasted values are normalised, so
  uppercase, spaces and colon-separated (`aa:bb:cc…`) formats all work.
- Streams large files in 1 MiB chunks instead of loading them whole.

### 🎣 Phishing Simulator

- Eight multiple-choice scenarios drawn from real-world phishing patterns,
  each with a category, difficulty and point value.
- Explanations and a list of red flags after every answer.
- Final score by percentage and points, plus a full review of every answer.

## Requirements

- Python 3.10 or newer (developed on 3.13)
- [Streamlit](https://streamlit.io) — the only third-party dependency

## Getting started

```bash
# 1. Create and activate a virtual environment
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run the app
streamlit run app.py
```

Streamlit opens the app at <http://localhost:8501>.

## Project layout

| File               | Purpose                                                         |
| ------------------ | --------------------------------------------------------------- |
| `app.py`           | Streamlit controller — layout, widgets, and rendering           |
| `password_logic.py` | Password scoring engine, pattern library, entropy calculations |
| `file_handling.py` | Hashing, digest normalisation/verification, file metadata       |
| `phishing_data.py` | Quiz question bank and scoring/feedback logic                   |
| `requirements.txt` | Runtime dependencies                                            |

The three logic modules are UI-agnostic: they contain no Streamlit imports and
return plain dictionaries, so they can be reused or unit-tested on their own.

```python
import password_logic as pw
import file_handling as fh
import phishing_data as pq

pw.analyze_password("correct-horse-battery-staple")["label"]
fh.hash_bytes(b"hello", ["sha256"])["sha256"]
pq.score_quiz({1: 0, 2: 1})["percent"]
```

## Notes and limitations

- Passwords are analysed in memory only. Nothing is logged, persisted or
  transmitted.
- Verifying a hash proves **integrity**, not safety — a malicious file can have
  a perfectly valid hash if the source page was tampered with.
- MD5 and SHA-1 are fine for quick integrity checks but are broken for
  security purposes; prefer SHA-256.
- The crack-time figure assumes a fast hash and a very fast offline attacker.
  Slow, salted server-side hashing (bcrypt, scrypt, Argon2) buys far more time
  than any password-composition rule.
>>>>>>> 48181de (Initial commit: Cyber Safety Toolkit Streamlit app)
