"""Command line: scan recent Gmail messages, or the built-in example emails.

    python detector.py --demo
    python detector.py --count 10
"""
import argparse
import getpass
import json
from datetime import datetime, timezone
from pathlib import Path

from risk_engine import analyze_email

SAMPLES = Path(__file__).resolve().parent / "sample_emails.json"


def build_report(emails):
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    return [{
        "timestamp": now,
        "sender": mail["sender"],
        "subject": mail["subject"],
        **analyze_email(mail["sender"], mail["subject"], mail["body"],
                        dmarc_pass=mail.get("dmarc_pass", False)),
    } for mail in emails]


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--demo", action="store_true", help="use the example emails")
    parser.add_argument("--count", type=int, default=5, help="how many emails to scan")
    parser.add_argument("--output", type=Path, default=Path("phishing_report.json"))
    args = parser.parse_args()

    if args.demo:
        emails = json.loads(SAMPLES.read_text(encoding="utf-8"))
    else:
        from imapclient.exceptions import LoginError

        from gmail_reader import fetch_last_emails
        user = input("Gmail address: ")
        password = getpass.getpass("Gmail app password (hidden): ")
        try:
            emails = fetch_last_emails(user, password, args.count)
        except LoginError:
            raise SystemExit("Gmail rejected that sign-in. Check that you used an app "
                             "password, not your normal one.")
        except OSError as error:
            raise SystemExit(f"Could not reach Gmail: {error}")

    report = build_report(emails)
    for item in report:
        print(f"\n{item['risk_score']:>3}/100  {item['classification']}")
        print(f"  From:    {item['sender']}\n  Subject: {item['subject']}")
        for reason in item["reasons"]:
            print(f"  - {reason}")
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"\nSaved {len(report)} results to {args.output}")


if __name__ == "__main__":
    main()
