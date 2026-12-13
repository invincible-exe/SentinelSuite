"""Cyber safety toolkit, Streamlit controller.

Imports the three logic modules and wires them to the UI: each widget calls
the matching function in ``password_logic``, ``file_handling`` or ``phishing_data``.

Run with: streamlit run app.py
"""

from __future__ import annotations

import streamlit as st

import file_handling as fh
import password_logic as pw
import phishing_data as pq

st.set_page_config(
    page_title = "SentinelSuite",
    page_icon="🛡️",
    layout = "wide",
    initial_sidebar_state = "collapsed",
)

#-------------------------------------------------------
# Styling
#-------------------------------------------------------

st.markdown(
    """
    <style>
      .block-container{ padding-top:2rem; max-width: 1100px;}
      .toolkit-header {
        background:linear-gradient(120deg, #10233f 0%, #1b4b7a 55%, #0f766e 100%);
        color: #ffffff;
        padding: 1.6rem 1.8rem;
        border-radius: 16px;
        margin-bottom: 1.2rem;
       }
       .toolkit-header h1{margin: 0; font-size: 2rem;letter-spacing: -0.02em;}
       .toolkit-header p{margin:0.35rem 0 0;opacity:0.85;}
       .status-card{
         border: 1px solid rgba(128, 128,128,0.28);
         border-radius:12px;
         padding:0.9rem 1rem;
         margin-bottom:0.6rem;
       }
       .score-label{font-size:1.05rem;font-weight:700;}
       .mono-block{
         font-family:ui-monospace, SFMono-Regular, Menlo, monospace;
         background:rgba(128,128,128,0.12);
         border-left:4px solid #1b4b7a;
         padding:0.9rem 1rem;
         border-radius:8px;
         white-space:pre-wrap;
         font-size:0.92rem;
       }
       div[data-testid="stMetricValue"]{font-size:1.5rem;}
    </style>
    """,
    unsafe_allow_html=True,
)

st.markdown(
    """
    <div class = "toolkit-header">
      <h1>🛡️SentinelSuite</h1>
      <p>Check password strength, hash, verify files, and learn to spot phishing.</p>
    </div>
    """,
    unsafe_allow_html=True,
)

password_tab, hashing_tab, quiz_tab = st.tabs(
    ["🔑Password Strength", "📁File Hash", "🎣Phishing Simulator"]
)

#----------------------------------------
# Tab 1 Password strength
#----------------------------------------

def render_password_tab() -> None:
    st.subheader("How strong is your password?")
    st.caption(
        "Everything is analysed locally in this session. Nothing is stored or sent anywhere."
    )

    col_input, col_options = st.columns([3, 1])
    with col_input:
        password = st.text_input(
            "Password",
            type = "password",
            placeholder = "Type a password to check its vulnerability...",
            help = "Try a long passphrase and watch the score respond.",
        )

    with col_options:
        st.write("")
        show = st.toggle("Reveal", value=False, help = "Show the password in plain text.")

        if show and password:
            st.caption(f"Plain text: `{password}`")

    if not password:
        st.info("Enter a password to see strength, entropy and personal feedback.")
        return

    personal = st.text_input(
        "Optional: words to avoid (comma separated)",
        placeholder = "your name, username, email, company",
        help = "Matches are penalised because they are easy to guess or find online.",
    )
    personal_inputs = tuple(
        part.strip() for part in personal.split(",") if part.strip()
    )

    result = pw.analyze_password(password, personal_inputs)

    metric_col = st.columns(4)
    metric_col[0].metric("Score", f"{result['score']}/100")
    metric_col[1].metric("Entropy", f"{result['entropy_bits']} bits")
    metric_col[2].metric("Length", f"{result['length']} chars")
    metric_col[3].metric("Crack time", result["crack_time"])

    st.markdown(
        f"<p class = 'score-label' style = 'color:{result['color']};'>"
        f"{result['label']}</p>",
        unsafe_allow_html = True,
    )
    st.progress(min(1.0, result["score"] / 100))

    left, right = st.columns(2)

    with left:
        st.markdown("**Requirements**")
        for check in result["checks"]:
            icon = "✔️" if check["passed"] else "❌"
            st.markdown(f"{icon} {check['label']}")
        st.caption(f"{result['checks_passed']}/{len(result['checks'])} checks passed")

    with right:
        st.markdown("**Feedback**")
        styles = {
            pw.FEEDBACK_GOOD: st.success,
            pw.FEEDBACK_WARN: st.warning,
            pw.FEEDBACK_BAD: st.error,
        }
        for item in result["feedback"]:
            styles[item["level"]](f"**{item['title']}** — {item['message']}")

        if result["patterns"]:
            st.caption("Detected patterns: " + ", ".join(result["patterns"]))

    with st.expander("How the score is evaluated"):
        st.markdown(
            f"""
            - **Entropy:** `length * log2(alphabet size)`. This password draws from a pool
            of **{result['pool_size']}** characters.
            - **Penalties:** common password, personal information, repeated characters,
            sequences, keyboard walks and year fragments.
            - **Crack time** assumes an offline attacker making **10 billion guesses/second** against a fast hash. Slow server-side hashing buys much more time.
            - Score bands: 0–24 very weak · 25–49 weak · 50–74 moderate · 75–89 strong · 90+ very strong.
            """
        )


#-----------------------------------------
# Tab 2, File hashing
#-----------------------------------------

def render_hashing_tab() -> None:
    st.subheader("Generate and verify a file hash")
    st.caption(
        "Pick a file to fingerprint it with cryptographic hashes, then compare it with a given hash."
    )

    algorithms = st.multiselect(
        "Hash algorithms",
        options = list(fh.HASH_ALGORITHMS),
        default = list(fh.DEFAULT_ALGORITHMS),
        help = "SHA-256 is the usual choice. MD5/SHA-1 are fine for integrity checks but broken for security.",
    )

    uploaded = st.file_uploader(
        "Choose a file",
        type = None,
        help = "The file is hashed in memory and is not uploaded anywhere by this app.",
    )

    if not uploaded:
        st.info("Select a file to generate its hashes.")
        return

    if not algorithms:
        st.warning("Choose at least one algorithm to compute a hash.")
        return

    data = uploaded.getvalue()
    meta = fh.bytes_metadata(uploaded.name, len(data))

    info_cols = st.columns(3)
    info_cols[0].metric("File", meta["name"])
    info_cols[1].metric("Size", meta["size_readable"])
    info_cols[2].metric("Extension", meta["extension"])

    digests = fh.hash_bytes(data, algorithms)

    st.markdown("**Generated hashes**")
    for name in algorithms:
        st.caption(name.upper())
        st.code(digests[name], language=None)

    st.divider()
    st.markdown("**Verify against a known hash**")

    with st.form("verify_hash_form"):
        expected = st.text_input(
            "Expected hash",
            placeholder = "Paste the published hash here...",
            help = "Colons, spaces and uppercase letters are normalised automatically.",
        )
        algorithm = st.selectbox(
            "Algorithm",
            options = algorithms,
            index = 0,
        )
        submitted = st.form_submit_button("Verify")

        if submitted:
            if not expected.strip():
                st.warning("Paste a hash to compare.")
            else:
                outcome = fh.verify_hash(None, expected, algorithm=algorithm, data=data)
                if outcome["match"]:
                    st.success(
                        f"**Match** — the file's {algorithm.upper()} digest is identical to the expected value."
                    )
                else:
                    st.error(
                        f"**Mismatch** — the file does not match the expected {algorithm.upper()} digest."
                    )
                    if not outcome["expected_length_ok"]:
                        st.caption(
                            f"The expected hash has {len(outcome['expected'])} characters; "
                            f"{algorithm.upper()} produces {len(outcome['actual'])}."
                        )
                    st.code(outcome["actual"], language=None)

    with st.expander("What the hash tells you"):
        st.markdown(
            """
            - A hash is a fixed-length fingerprint. Identical files always produce the
            identical digest; a one-byte change produces a completely different one.
            - Hash files you download and compare with the publisher's published hash.
            - A match proves integrity, not that the file is safe. A malicious file can have a perfectly
            valid hash if the publisher's page was tampered with.
            """
        )


#----------------------------------------------------
# Tab 3, Phishing quiz
#---------------------------------------------------

def _reset_quiz() -> None:
    st.session_state["quiz_index"] = 0
    st.session_state["quiz_answers"] = {}
    st.session_state["quiz_finished"] = False

def _init_quiz() -> None:
    st.session_state.setdefault("quiz_index", 0)
    st.session_state.setdefault("quiz_answers", {})
    st.session_state.setdefault("quiz_finished", False)

def render_quiz_tab() -> None:
    _init_quiz()
    answers: dict[int, int] = st.session_state["quiz_answers"]
    index: int = st.session_state["quiz_index"]

    st.subheader("Spot the phishing attempt")
    st.caption(
        "Eight real-world scenarios. Pick the best answer and read the explanation."
    )

    if st.session_state["quiz_finished"]:
        _render_quiz_results(answers)
        return

    question = pq.get_question(index)
    total = pq.total_questions()
    answered_count = len(answers)

    header_left, header_right = st.columns([3, 1])
    with header_left:
        st.progress(
            answered_count / total,
            text = f"Question {index + 1} of {total} · {answered_count} answered",
        )
    with header_right:
        st.caption(f"{question['category']} · {question['difficulty']} · {question['points']} pts")

    st.markdown(
        f"<div class = 'mono-block'>{question['scenario']}</div>",
        unsafe_allow_html = True,
    )
    st.markdown(f"### {question['question']}")

    selected = answers.get(question["id"])

    for option_index, option in enumerate(question["options"]):
        if selected is None:
            if st.button(option, key=f"q{question['id']}_opt{option_index}", use_container_width=True):
                answers[question["id"]] = option_index
                st.rerun()
        else:
            is_correct = option_index == question["correct_index"]
            is_selected = option_index == selected
            prefix = "✔️" if is_correct else ("❌" if is_selected else "◻️")
            st.button(
                f"{prefix} {option}",
                key = f"q{question['id']}_opt{option_index}",
                disabled = True,
                use_container_width = True,
            )

    if selected is not None:
        correct = selected == question["correct_index"]
        if correct:
            st.success("Correct, well spotted.")
        else:
            st.error(
                f"Not quite. The best answer: **{question['options'][question['correct_index']]}**"
            )
        st.info(question["explanation"])
        st.caption("Red flags: " + " · ".join(question["red_flags"]))

        is_last = index >= total - 1
        if st.button("See results" if is_last else "Next question", type="primary"):
            if is_last:
                st.session_state["quiz_finished"] = True
            else:
                st.session_state["quiz_index"] = index + 1
            st.rerun()

    st.divider()
    if st.button("Restart quiz"):
        _reset_quiz()
        st.rerun()


def _render_quiz_results(answers: dict[int, int]) -> None:
    summary = pq.score_quiz(answers)

    st.markdown(f"### Result: {summary['title']}")
    metric_cols = st.columns(3)
    metric_cols[0].metric("Score", f"{summary['percent']}%")
    metric_cols[1].metric("Correct", f"{summary['correct']}/{summary['total']}")
    metric_cols[2].metric("Points", f"{summary['points']}/{summary['max_points']}")

    st.progress(summary["percent"] / 100)
    st.info(f"**{summary['message']}**\n\n{summary['advice']}")

    with st.expander("Review every answer", expanded=True):
        for item in summary["review"]:
            icon = "✔️" if item["is_correct"] else "❌"
            st.markdown(f"**{icon} Q{item['id']} · {item['category']}** — {item['question']}")
            if item["selected_text"]:
                st.caption(f"Your answer: {item['selected_text']}")
            else:
                st.caption("Your answer: not answered")
            if not item["is_correct"]:
                st.caption(f"Correct answer: {item['correct_text']}")
            st.caption(item["explanation"])

    if st.button("Try again", type="primary"):
        _reset_quiz()
        st.rerun()


#----------------------------------------------------
# Wire tabs to render functions
#----------------------------------------------------

with password_tab:
    render_password_tab()

with hashing_tab:
    render_hashing_tab()

with quiz_tab:
    render_quiz_tab()
