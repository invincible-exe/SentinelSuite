"""Phishing quiz question bank and scoring logic.

This module is UI-agnostic and returns plain dictionaries for use by app.py
or standalone unit tests.
"""

from __future__ import annotations

_QUESTIONS: tuple[dict, ...] = (
    {
        "id": 1,
        "category": "Email",
        "difficulty": "Easy",
        "points": 10,
        "scenario": (
            "From: security@paypa1-alerts.com\n"
            "Subject: Urgent: Your account has been limited\n\n"
            "Dear Customer,\n"
            "We noticed unusual login activity. Verify your identity within 24 hours "
            "or your account will be permanently suspended.\n"
            "Verify Now -> http://paypa1.com.login-secure.xyz/verify"
        ),
        "question": "Is this email legitimate?",
        "options": [
            "Yes — security alerts always include a 24-hour verification link.",
            "No — it uses a lookalike domain ('paypa1'), a generic greeting, and a deceptive link.",
            "Maybe — click the link first to see if the page looks real.",
            "Yes — the sender address contains the word 'security'.",
        ],
        "correct_index": 1,
        "explanation": (
            "The sender uses a typosquatted domain ('paypa1' with a digit '1' instead of 'l'), "
            "and the real destination domain of the link is 'login-secure.xyz', not paypal.com."
        ),
        "red_flags": [
            "Lookalike domain (paypa1 vs paypal)",
            "Mismatched link domain (login-secure.xyz)",
            "Artificial 24-hour urgency",
            "Generic greeting ('Dear Customer')",
        ],
    },
    {
        "id": 2,
        "category": "SMS (Smishing)",
        "difficulty": "Easy",
        "points": 10,
        "scenario": (
            "SMS from +1-800-555-0192:\n\n"
            "BANK ALERT: A new device was paired to your account.\n"
            "If this was NOT you, call 0800-111-2222 or cancel here:\n"
            "https://bank-secure-login.net/cancel"
        ),
        "question": "What is the safest next step?",
        "options": [
            "Call the 0800 number listed in the text message immediately.",
            "Open the link to cancel the new device before it accesses your funds.",
            "Open your bank's official app or call the number on the back of your card.",
            "Reply 'STOP' to the SMS so the login is blocked.",
        ],
        "correct_index": 2,
        "explanation": (
            "Never trust links or phone numbers inside an unexpected alert. "
            "Always navigate independently using your saved bookmark, official app, "
            "or the phone number printed on your physical bank card."
        ),
        "red_flags": [
            "Unofficial lookalike domain",
            "Unverified callback number",
            "Panic-inducing account takeover claim",
        ],
    },
    {
        "id": 3,
        "category": "Email",
        "difficulty": "Medium",
        "points": 15,
        "scenario": (
            "From: it-helpdesk@company-portal-support.com\n"
            "Subject: Mandatory password reset — action required by 5:00 PM\n\n"
            "Hi there,\n"
            "IT Security requires all employees to migrate credentials before end of day. "
            "Sign in with your current password to complete migration:\n"
            "Reset Password -> https://company-portal-support.com/sso"
        ),
        "question": "How should you handle this request?",
        "options": [
            "Log in and reset now so you are not locked out at 5:00 PM.",
            "Forward it to your team so nobody misses the deadline.",
            "Do not click; report it to your internal IT desk via an official channel.",
            "Reply to the email asking if the link is legitimate.",
        ],
        "correct_index": 2,
        "explanation": (
            "The message comes from an external lookalike domain rather than your organisation's "
            "real domain and uses an end-of-day deadline to pressure you into entering SSO credentials."
        ),
        "red_flags": [
            "External domain impersonating internal IT",
            "Same-day deadline pressure",
            "Asks for existing credentials via an external link",
        ],
    },
    {
        "id": 4,
        "category": "Website",
        "difficulty": "Medium",
        "points": 15,
        "scenario": (
            "You search for 'Microsoft 365 login' and click the top sponsored result.\n"
            "Address bar shows: https://micros0ft-365-auth.com/login\n"
            "The padlock icon is present and the page design looks identical to Microsoft's."
        ),
        "question": "Does the HTTPS padlock mean this login page is safe?",
        "options": [
            "Yes — HTTPS guarantees the website belongs to Microsoft.",
            "Yes — sponsored search results are vetted and cannot be malicious.",
            "No — HTTPS only encrypts traffic; the domain is not microsoft.com or microsoftonline.com.",
            "Only if the page also asks for your two-factor code.",
        ],
        "correct_index": 2,
        "explanation": (
            "HTTPS only means the connection between your browser and that server is encrypted — "
            "attackers routinely obtain free TLS certificates for phishing domains and buy search ads."
        ),
        "red_flags": [
            "Misspelled domain ('micros0ft-365-auth.com')",
            "Sponsored ad result used to hijack brand searches",
            "HTTPS padlock misused as a false trust signal",
        ],
    },
    {
        "id": 5,
        "category": "Voice (Vishing)",
        "difficulty": "Medium",
        "points": 15,
        "scenario": (
            "Incoming call — Caller ID displays 'Amazon Support'.\n\n"
            "Caller: 'We blocked an unusual $149.99 charge on your Prime account. "
            "To issue a refund, please read back the 6-digit verification code we just texted you "
            "and confirm your account password.'"
        ),
        "question": "What should you do?",
        "options": [
            "Read the 6-digit code — the caller ID confirmed it is Amazon.",
            "Refuse, hang up, and check your orders directly inside the official Amazon app or website.",
            "Give only the 6-digit code, not the password.",
            "Ask the caller for their employee badge number before sharing the code.",
        ],
        "correct_index": 1,
        "explanation": (
            "Caller ID is trivial to spoof. The attacker triggered a real password reset or login "
            "on your account and needs the one-time code you received to take it over."
        ),
        "red_flags": [
            "Caller ID spoofing",
            "Requests a one-time verification code or password",
            "Unexpected refund lure",
        ],
    },
    {
        "id": 6,
        "category": "Email (BEC)",
        "difficulty": "Hard",
        "points": 20,
        "scenario": (
            "From: cfo@yourcompany.com\n"
            "Subject: Confidential — urgent wire transfer\n\n"
            "Hi,\n"
            "I'm stuck in an off-site board meeting and can't take calls. Please process a "
            "$12,500 wire to our new vendor before 3 PM today. Keep this confidential for now "
            "until the deal closes.\n"
            "— David Chen, CFO"
        ),
        "question": "The sender address matches the CFO's real email. What should you do?",
        "options": [
            "Process the wire right away since it came from the CFO's actual email.",
            "Reply to the email thread to double-check the bank account details.",
            "Verify out-of-band by calling the CFO or finance lead on a known internal number.",
            "Send half now and confirm the rest tomorrow.",
        ],
        "correct_index": 2,
        "explanation": (
            "In Business Email Compromise (BEC), attackers either compromise a real inbox or "
            "spoof it, then forbid phone verification ('can't take calls', 'keep this confidential'). "
            "Always confirm payment changes through an independent, known phone number."
        ),
        "red_flags": [
            "Urgent wire transfer request",
            "Explicitly discourages calling ('can't take calls')",
            "Secrecy instruction ('keep this confidential')",
            "Bypasses normal invoice/procurement workflow",
        ],
    },
    {
        "id": 7,
        "category": "QR Code (Quishing)",
        "difficulty": "Hard",
        "points": 20,
        "scenario": (
            "A sticker on a café table says: 'Scan for free Wi-Fi & 15% off!'\n"
            "After scanning, your phone previews the URL: http://cafe-guest-login.info/oauth\n"
            "The page prompts you to sign in with your Google or Microsoft account."
        ),
        "question": "Why is signing in here risky?",
        "options": [
            "It is safe because the café placed the card on the table.",
            "Attackers paste malicious QR stickers over real ones to harvest OAuth/email logins.",
            "HTTP is fine on public Wi-Fi login portals.",
            "QR codes can only open verified local business pages.",
        ],
        "correct_index": 1,
        "explanation": (
            "Physical QR codes are easy to cover with a malicious sticker ('quishing'). "
            "The unencrypted HTTP link to an unrelated '.info' domain asking for your Google/Microsoft "
            "login is a classic credential-harvesting trap."
        ),
        "red_flags": [
            "Unrelated third-party '.info' domain",
            "Unencrypted HTTP login page",
            "Requests primary Google/Microsoft SSO credentials for café Wi-Fi",
        ],
    },
    {
        "id": 8,
        "category": "Email",
        "difficulty": "Hard",
        "points": 20,
        "scenario": (
            "From: noreply@github.com\n"
            "Subject: [GitHub] A new public key was added to your account\n\n"
            "Hey @alex-dev,\n"
            "An Ed25519 SSH key was recently added to your GitHub account.\n"
            "If you recognise this change, you can ignore this email.\n"
            "If not, review your SSH keys at https://github.com/settings/keys"
        ),
        "question": "How should you assess this message?",
        "options": [
            "Legitimate — sender and link both match github.com, addresses your handle, and asks for no secrets.",
            "Phishing — any email containing a link must be malicious.",
            "Phishing — GitHub never notifies users when SSH keys are added.",
            "Malicious — it mentions SSH keys to trick you into downloading malware.",
        ],
        "correct_index": 0,
        "explanation": (
            "Not every security email is phishing. Here the sender domain and destination link "
            "both match github.com, your specific username is used, and there is no artificial panic "
            "or request for passwords. Still, opening github.com/settings/keys directly is always good habit."
        ),
        "red_flags": [
            "No red flags — legitimate notification (always verify domain & avoid panic reactions)",
        ],
    },
)


def total_questions() -> int:
    """Return the total number of quiz questions."""
    return len(_QUESTIONS)


def get_question(index: int) -> dict:
    """Return the question dictionary at ``index``."""
    return _QUESTIONS[index % len(_QUESTIONS)]


def score_quiz(answers: dict[int, int]) -> dict:
    """Score submitted quiz ``answers`` (mapping question id -> option index)."""
    correct = 0
    points = 0
    max_points = sum(q["points"] for q in _QUESTIONS)
    review: list[dict] = []

    for q in _QUESTIONS:
        selected = answers.get(q["id"])
        is_correct = selected == q["correct_index"]
        if is_correct:
            correct += 1
            points += q["points"]

        selected_text = (
            q["options"][selected]
            if selected is not None and 0 <= selected < len(q["options"])
            else None
        )

        review.append({
            "id": q["id"],
            "category": q["category"],
            "question": q["question"],
            "is_correct": is_correct,
            "selected_text": selected_text,
            "correct_text": q["options"][q["correct_index"]],
            "explanation": q["explanation"],
        })

    total = len(_QUESTIONS)
    percent = round((points / max_points) * 100) if max_points else 0

    if percent >= 90:
        title = "Security Expert 🏆"
        message = "Outstanding phishing awareness!"
        advice = "You consistently checked domains, sender channels, and social-engineering cues."
    elif percent >= 70:
        title = "Security Savvy 🎯"
        message = "Strong performance overall."
        advice = "Review any missed items below — especially BEC and QR-code scenarios."
    elif percent >= 50:
        title = "Getting There 🔎"
        message = "Solid baseline, with a few blind spots."
        advice = "Always inspect the real domain and verify urgent financial/login requests out-of-band."
    else:
        title = "Needs Practice ⚠️"
        message = "Several high-risk gaps detected."
        advice = "Read through each explanation below and practise spotting domain lookalikes and urgency traps."

    return {
        "title": title,
        "message": message,
        "advice": advice,
        "correct": correct,
        "total": total,
        "points": points,
        "max_points": max_points,
        "percent": percent,
        "review": review,
    }
