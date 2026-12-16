import pytest

from risk_engine import (HIGH_RISK, SUSPICIOUS, analyze_email, check_link, check_sender,
                         impersonated_brand, main_domain)


def points(findings):
    return sum(p for p, _ in findings)


@pytest.mark.parametrize("host, brand", [
    ("paypa1.com", "paypal"),
    ("arnazon.com", "amazon"),
    ("goog1e.com", "google"),
    ("paypal.com.secure-login.ru", "paypal"),
    ("microsoft-support.xyz", "microsoft"),
    ("netfllx.com", "netflix"),
])
def test_lookalike_domains_are_caught(host, brand):
    assert impersonated_brand(host) == brand


@pytest.mark.parametrize("host", [
    "paypal.com", "www.paypal.com", "accounts.google.com", "amazon.co.uk", "amazon.de",
    "uel.ac.uk", "evri.com", "pineapple.com", "t.company.com",
])
def test_genuine_domains_are_not_accused(host):
    assert impersonated_brand(host) is None


def test_main_domain_handles_uk_addresses():
    assert main_domain("shop.bbc.co.uk") == "bbc.co.uk"
    assert main_domain("accounts.google.com") == "google.com"


def test_at_sign_link_reports_the_real_destination():
    reasons = [r for _, r in check_link("https://google.com:443@evil.example/login")]
    assert any("evil.example" in r for r in reasons)


def test_only_exact_shorteners_match():
    assert points(check_link("https://t.co/abc")) > 0
    assert check_link("https://t.company.com/abc") == []


def test_raw_ip_link():
    assert points(check_link("https://192.168.4.20/login")) >= 30


@pytest.mark.parametrize("url", ["", "https://", "https://[broken", "not a link"])
def test_broken_links_do_not_crash(url):
    check_link(url)


def test_display_name_spoofing():
    assert points(check_sender("PayPal Support <help@gmail.com>")) > 0
    assert check_sender("PayPal <service@paypal.com>") == []


def test_company_called_limited_is_not_a_threat():
    result = analyze_email("hr@shop.example", "Rota", "Example Trading Limited rota attached")
    assert not any("Threat" in r for r in result["reasons"])


def test_every_link_is_checked_not_just_the_first():
    body = "Our site https://uel.ac.uk and https://paypa1.com/login"
    assert any("Link imitates Paypal" in r for r in analyze_email("", "", body)["reasons"])


def test_many_ordinary_links_do_not_add_up():
    body = " ".join(f"http://news{i}.example/story" for i in range(40))
    assert analyze_email("", "Newsletter", body)["rule_score"] <= 5


def test_obvious_phishing_is_high_risk():
    result = analyze_email(
        "PayPal <security@paypa1.com>", "Urgent: verify your account",
        "Your account has been limited. Verify your account immediately at "
        "http://paypal.com.secure-login.example/verify")
    assert result["risk_score"] >= HIGH_RISK


def test_ordinary_message_is_low_risk():
    result = analyze_email("sam@student.example", "Lunch tomorrow?",
                           "See you at 1pm in the canteen. Bring the networks notes.")
    assert result["risk_score"] < SUSPICIOUS


def test_verified_google_alert_passes_but_a_fake_one_does_not():
    subject = "Security alert"
    body = "We noticed a new sign-in to your Google Account on a Windows device."
    genuine = analyze_email("Google <no-reply@accounts.google.com>", subject, body,
                            dmarc_pass=True)
    fake = analyze_email("Google <no-reply@goog1e.com>", subject, body, dmarc_pass=True)
    assert genuine["risk_score"] < SUSPICIOUS <= fake["risk_score"]


def test_dmarc_pass_on_a_free_mailbox_earns_no_trust():
    args = ("Someone <x@gmail.com>", "Hello", "Please verify your account")
    assert (analyze_email(*args, dmarc_pass=True)["risk_score"]
            == analyze_email(*args)["risk_score"])


def test_empty_email():
    assert analyze_email(None, None, None)["risk_score"] == 0
