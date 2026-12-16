import json

from detector import SAMPLES, build_report
from gmail_reader import parse_message
from ml_engine import get_model_metrics, predict_phishing, top_phishing_terms

RAW = (b"Authentication-Results: mx.google.com; dkim=pass; dmarc=pass header.from=google.com\r\n"
       b"From: Google <no-reply@accounts.google.com>\r\nSubject: =?utf-8?q?Caf=C3=A9?=\r\n"
       b"Content-Type: text/plain; charset=utf-8\r\n\r\nHello\r\n")


def test_model_separates_clear_cases():
    assert predict_phishing("Dear customer, your account will expire, verify your password") > 0.9
    assert predict_phishing("Meeting moved to Tuesday, agenda attached, see you there") < 0.5
    assert predict_phishing("") == 0.0
    assert top_phishing_terms("verify your account")


def test_published_numbers_come_from_unseen_emails():
    metrics = get_model_metrics()
    assert metrics["held_out_test"]["emails"] > 5000
    assert metrics["full_app"]["flagged_for_review"]["recall"] > 0.9


def test_message_parsing():
    mail = parse_message(RAW)
    assert mail["subject"] == "Café" and mail["body"].strip() == "Hello"
    assert mail["dmarc_pass"] is True


def test_forged_authentication_header_is_ignored():
    assert parse_message(RAW.replace(b"mx.google.com", b"evil.example"))["dmarc_pass"] is False


def test_unknown_charset_does_not_crash():
    parse_message(RAW.replace(b"charset=utf-8", b"charset=made-up"))


def test_sample_report_ranks_phishing_above_normal_mail():
    report = build_report(json.loads(SAMPLES.read_text(encoding="utf-8")))
    assert report[0]["risk_score"] > report[-1]["risk_score"]


def test_dashboard_runs_and_scores_an_example():
    from streamlit.testing.v1 import AppTest
    app = AppTest.from_file("../dashboard.py", default_timeout=60).run()
    assert not app.exception
    app.selectbox[0].select("Urgent: verify your account").run()
    app.button[0].click().run()
    assert not app.exception
    assert any("HIGH RISK" in e.value for e in app.error)
