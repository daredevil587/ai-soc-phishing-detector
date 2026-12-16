"""Read recent Gmail messages over IMAP. Read-only: nothing is marked or changed."""
import email
import email.policy
import re

from imapclient import IMAPClient


def parse_message(raw):
    message = email.message_from_bytes(raw, policy=email.policy.default)
    part = message.get_body(preferencelist=("plain", "html"))
    try:
        body = part.get_content() if part else ""
    except (LookupError, UnicodeError):  # unknown or broken text encoding
        body = part.get_payload(decode=True).decode("utf-8", errors="replace")
    # The top header is the one Gmail added. Any lower ones could be forged.
    auth = message.get_all("Authentication-Results") or [""]
    verdict = str(auth[0])
    return {
        "sender": str(message["from"] or ""),
        "subject": str(message["subject"] or ""),
        "body": body,
        "dmarc_pass": verdict.strip().startswith("mx.google.com")
        and bool(re.search(r"\bdmarc=pass\b", verdict)),
    }


def fetch_last_emails(user, app_password, count=5):
    with IMAPClient("imap.gmail.com") as server:
        server.login(user, app_password)
        server.select_folder("INBOX", readonly=True)
        latest = server.search(["ALL"])[-count:]
        messages = server.fetch(latest, ["BODY.PEEK[]"]) if latest else {}
    return [parse_message(messages[i][b"BODY[]"]) for i in latest if i in messages]
