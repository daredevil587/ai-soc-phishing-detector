"""Combine explainable rules with the trained model into a 0-100 risk score."""
import ipaddress
import re
from email.utils import parseaddr
from urllib.parse import urlsplit

from ml_engine import predict_phishing, top_phishing_terms

HIGH_RISK = 75
SUSPICIOUS = 40
MODEL_POINTS = 60  # chosen on validation emails, see "How the score works" in the README

HIGH_LABEL = "HIGH RISK - Likely Phishing"
SUSPICIOUS_LABEL = "SUSPICIOUS - Needs Review"
LOW_LABEL = "LOW RISK - No Strong Indicators"

# Each brand and the domains it really sends from.
BRANDS = {
    "paypal": {"paypal.com", "paypal.co.uk", "paypal.me"},
    "amazon": {"amazon.com", "amazon.co.uk", "amazon.de", "amazon.fr", "amazon.es",
               "amazon.it", "amazon.in", "amazon.ca", "amazonaws.com"},
    "microsoft": {"microsoft.com", "office.com", "live.com", "outlook.com",
                  "microsoftonline.com"},
    "google": {"google.com", "gmail.com", "youtube.com", "google.co.uk", "google.de",
               "google.fr", "google.es", "google.it", "google.co.in", "google.ca"},
    "apple": {"apple.com", "icloud.com"},
    "netflix": {"netflix.com"},
    "hmrc": {"hmrc.gov.uk", "www.gov.uk"},
    "barclays": {"barclays.co.uk", "barclays.com"},
}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly",
              "rebrand.ly"}
FREE_MAIL = {"gmail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com", "icloud.com"}
# Anyone can send through these, so passing DMARC there proves nothing about the brand.
SHARED_SENDERS = FREE_MAIL | {"amazonaws.com"}
VERIFIED_SENDER_POINTS = 30
TWO_PART_ENDINGS = {"co.uk", "gov.uk", "ac.uk", "org.uk", "com.au", "co.in", "com.np"}

# name, points for the first hit, most points the group can add, phrases
WORD_RULES = [
    ("Urgent language", 10, 20,
     ["urgent", "immediately", "action required", "verify now", "within 24 hours",
      "final notice", "act now"]),
    ("Threat about an account", 15, 25,
     ["account suspended", "account has been suspended", "account is suspended",
      "account has been limited", "account is limited", "will be suspended",
      "account blocked", "account is blocked", "will be closed", "unauthorized",
      "unauthorised", "unusual activity"]),
    ("Asks for login or personal details", 20, 30,
     ["verify your account", "confirm your account", "confirm your password",
      "reset your password", "update your payment", "verify your identity",
      "confirm your identity", "enter your password", "validate your"]),
    ("Payment or money language", 5, 10,
     ["payment", "invoice", "bank", "transfer", "refund"]),
]
URL_PATTERN = re.compile(r"https?://[^\s<>\"')\]]+", re.I)


def edit_distance(a, b):
    """Fewest single-character changes that turn a into b."""
    row = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        previous, row[0] = row[0], i
        for j, cb in enumerate(b, 1):
            previous, row[j] = row[j], min(row[j] + 1, row[j - 1] + 1,
                                           previous + (ca != cb))
    return row[-1]


def main_domain(host):
    """accounts.google.com -> google.com, shop.bbc.co.uk -> bbc.co.uk"""
    parts = host.lower().strip(".").split(".")
    size = 3 if ".".join(parts[-2:]) in TWO_PART_ENDINGS else 2
    return ".".join(parts[-size:])


def impersonated_brand(host):
    """Return the brand a host is pretending to be, or None."""
    domain = main_domain(host)
    if any(domain in real or host in real for real in BRANDS.values()):
        return None
    name = domain.split(".")[0]
    plain = name.replace("rn", "m").translate(str.maketrans("01345", "oleas"))
    words = set(re.split(r"[.-]", host)) | set(plain.split("-"))
    for brand in BRANDS:
        if brand in words or plain == brand:
            return brand
        if len(brand) >= 6 and edit_distance(name, brand) == 1:
            return brand
    return None


def check_link(url):
    """Return a list of (points, reason) for one link."""
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
    except ValueError:
        return [(20, "Malformed link")]
    if not host:
        return []
    found = []
    if "@" in parts.netloc:
        found.append((30, f"Link hides its real destination ({host}) behind an '@'"))
    if parts.scheme.lower() != "https":
        found.append((5, f"Link is not encrypted (http): {host}"))
    if host in SHORTENERS:
        found.append((15, f"Shortened link hides the destination: {host}"))
    try:
        ipaddress.ip_address(host)
        found.append((30, f"Link goes to a raw IP address: {host}"))
    except ValueError:
        pass
    if "xn--" in host:
        found.append((25, f"Link uses look-alike characters: {host}"))
    brand = impersonated_brand(host)
    if brand:
        found.append((35, f"Link imitates {brand.title()}: {host}"))
    return found


def check_sender(sender):
    name, address = parseaddr(sender or "")
    host = address.rpartition("@")[2].lower()
    if not host:
        return []
    found = []
    brand = impersonated_brand(host)
    if brand:
        found.append((35, f"Sender imitates {brand.title()}: {host}"))
    for known, real in BRANDS.items():
        uses_name = re.search(rf"\b{known}\b", name, re.I)
        if uses_name and not brand and (main_domain(host) not in real or host in FREE_MAIL):
            found.append((25, f"Display name says {known.title()} but the address is {host}"))
    return found


def is_verified_brand(sender, dmarc_pass):
    """True when the mail provider confirmed the email really came from the brand."""
    domain = main_domain(parseaddr(sender or "")[1].rpartition("@")[2])
    return bool(dmarc_pass) and domain not in SHARED_SENDERS and any(
        domain in real for real in BRANDS.values())


def check_words(text):
    found = []
    for label, points, cap, phrases in WORD_RULES:
        hits = [p for p in phrases if re.search(rf"\b{re.escape(p)}\b", text)]
        if hits:
            score = min(cap, points + 5 * (len(hits) - 1))
            found.append((score, f"{label}: {', '.join(hits)}"))
    return found


def analyze_email(sender, subject, body, link="", dmarc_pass=False):
    """Score one email. dmarc_pass must come from your own mail provider's
    Authentication-Results header, never from the email's own text."""
    subject, body = subject or "", body or ""
    links = list(dict.fromkeys(filter(None, [(link or "").strip()] +
                                      URL_PATTERN.findall(body))))
    findings = check_sender(sender) + check_words(f"{subject} {body}".lower())
    # Only the worst link counts. Adding up every link would punish newsletters.
    findings += max(map(check_link, links), default=[],
                    key=lambda found: sum(points for points, _ in found))

    rule_score = min(100, sum(points for points, _ in findings))
    reasons = [reason for _, reason in findings]

    text = f"{subject} {body}"
    probability = predict_phishing(text)
    ml_score = round(probability * MODEL_POINTS)
    if probability >= 0.5:
        reasons.append("Model sees phishing wording: " + ", ".join(top_phishing_terms(text)))

    risk = min(100, rule_score + ml_score)
    if is_verified_brand(sender, dmarc_pass):
        risk = max(0, risk - VERIFIED_SENDER_POINTS)
        reasons.append("Sender verified: the domain is genuine and passed DMARC")
    label = (HIGH_LABEL if risk >= HIGH_RISK else
             SUSPICIOUS_LABEL if risk >= SUSPICIOUS else LOW_LABEL)
    return {
        "rule_score": rule_score,
        "ml_score": ml_score,
        "ml_probability": round(probability * 100, 1),
        "risk_score": risk,
        "classification": label,
        "reasons": reasons,
        "links": links,
    }
