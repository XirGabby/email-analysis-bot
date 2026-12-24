import email
import sys
import unittest
from email import policy
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from email_analysis import analyse, verdict  # noqa: E402

PHISH = """From: PayPal Security <alerts@paypa1-secure.example>
Reply-To: help@other-domain.example
Subject: Urgent: verify now or your account will be closed
Authentication-Results: mx.example; spf=fail dkim=fail dmarc=fail
MIME-Version: 1.0
Content-Type: text/html; charset="utf-8"

<html><body><p>Act now, within 24 hours.</p>
<a href="http://185.10.10.10/login">https://www.paypal.com/login</a>
</body></html>
"""

BENIGN = """From: Ada Lovelace <ada@example.com>
Subject: Meeting notes
Authentication-Results: mx.example; spf=pass dkim=pass dmarc=pass
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"

Notes attached to the shared drive. See you Tuesday.
"""


def parse(raw):
    return email.message_from_string(raw, policy=policy.default)


class TestEmailAnalysis(unittest.TestCase):
    def test_phish_scores_high(self):
        findings = analyse(parse(PHISH))
        score = sum(p for p, _ in findings)
        self.assertGreaterEqual(score, 50)
        self.assertIn("DO NOT CLICK", verdict(score))

    def test_phish_findings_cover_tricks(self):
        text = " ".join(f for _, f in analyse(parse(PHISH)))
        for needle in ("Reply-To", "impersonation", "SPF", "raw IP",
                       "actually goes to", "Pressure language"):
            self.assertIn(needle, text)

    def test_benign_scores_zero(self):
        findings = analyse(parse(BENIGN))
        self.assertEqual(sum(p for p, _ in findings), 0)

    def test_risky_attachment(self):
        raw = BENIGN.replace("text/plain", "multipart/mixed")
        msg = parse(BENIGN)
        msg.add_attachment(b"MZ", maintype="application",
                           subtype="octet-stream", filename="invoice.pdf.exe")
        text = " ".join(f for _, f in analyse(msg))
        self.assertIn("Risky attachment", text)


if __name__ == "__main__":
    unittest.main()
