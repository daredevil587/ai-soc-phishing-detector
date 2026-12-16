"""Streamlit dashboard: check one email, or review the example queue."""
import json
from pathlib import Path

import pandas as pd
import streamlit as st

from detector import SAMPLES, build_report
from ml_engine import get_model_metrics
from risk_engine import HIGH_RISK, MODEL_POINTS, SUSPICIOUS, analyze_email

REPO = "https://github.com/daredevil587/ai-soc-phishing-detector"

st.set_page_config(page_title="Phishing email checker", page_icon="🛡️", layout="wide")
st.title("Phishing email checker")
st.write("Paste an email to get a risk score from 0 to 100 and the reasons behind it. "
         "Nothing you paste is saved by this app.")


@st.cache_data
def samples():
    return json.loads(Path(SAMPLES).read_text(encoding="utf-8"))


def show_result(result):
    score = result["risk_score"]
    box = st.error if score >= HIGH_RISK else st.warning if score >= SUSPICIOUS else st.success
    box(f"**{score}/100: {result['classification']}**")
    st.progress(score / 100)
    left, right = st.columns(2)
    left.metric("Points from rules", result["rule_score"])
    right.metric("Points from the model", f"{result['ml_score']} of {MODEL_POINTS}")
    st.subheader("Why")
    for reason in result["reasons"] or ["No phishing signs found."]:
        # Show links as code so nobody can click a live phishing link here.
        st.markdown(f"- `{reason.replace('`', '')}`")
    if score < SUSPICIOUS:
        st.caption("A low score is not proof that an email is safe.")


check, queue, accuracy = st.tabs(["Check an email", "Example queue", "How accurate is it?"])

with check:
    choice = st.selectbox("Start from an example", ["Write my own"] +
                          [m["subject"] for m in samples()])
    example = next((m for m in samples() if m["subject"] == choice), {})
    with st.form("email"):
        sender = st.text_input("Sender", example.get("sender", ""),
                               placeholder="Name <name@company.com>")
        subject = st.text_input("Subject", example.get("subject", ""))
        body = st.text_area("Email text, including any links", example.get("body", ""),
                            height=180)
        verified = st.checkbox("My mail provider shows DMARC: PASS for this email",
                               example.get("dmarc_pass", False),
                               help="In Gmail, open the email, then the three dots, then "
                                    "Show original.")
        submitted = st.form_submit_button("Check this email", type="primary")
    if submitted:
        if sender or subject or body:
            show_result(analyze_email(sender, subject, body, dmarc_pass=verified))
        else:
            st.info("Add a sender, subject or some email text first.")

with queue:
    st.write("Invented emails, scored live and sorted so the riskiest comes first.")
    report = pd.DataFrame(build_report(samples())).sort_values("risk_score", ascending=False)
    st.dataframe(
        report[["risk_score", "classification", "sender", "subject", "reasons"]],
        hide_index=True, width="stretch",
        column_config={
            "risk_score": st.column_config.ProgressColumn("Risk", min_value=0, max_value=100,
                                                          format="%d"),
            "classification": "Result", "sender": "Sender", "subject": "Subject",
            "reasons": st.column_config.ListColumn("Reasons", width="large"),
        })
    st.download_button("Download as CSV", report.to_csv(index=False), "phishing_report.csv",
                       "text/csv")

with accuracy:
    metrics = get_model_metrics()
    app = metrics["full_app"]["flagged_for_review"]
    st.write(f"Tested on {app['emails']:,} emails that were kept out of training.")
    a, b, c = st.columns(3)
    a.metric("Phishing caught", f"{app['recall']:.1%}")
    b.metric("Real emails wrongly flagged", f"{app['false_alarm_rate']:.2%}")
    c.metric("Newer phishing caught", f"{metrics['newest_phishing']['recall']:.1%}",
             help="Trained on older phishing only, then tested on phishing from "
                  f"{metrics['newest_phishing']['from'][:4]} to "
                  f"{metrics['newest_phishing']['to'][:4]}.")
    st.write("The legitimate training emails are mostly from 2000 to 2008, so modern "
             "account alerts and payslips can score too high. The full results and limits "
             f"are in the [README]({REPO}#limits).")
