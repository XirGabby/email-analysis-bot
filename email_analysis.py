#!/usr/bin/env python3
"""Email analysis bot — flag a suspicious .eml before anyone clicks.

Stdlib only. Parses headers, authentication results, links and
attachments, then prints a plain-language verdict. It never opens
links or attachments.
"""
from __future__ import annotations

import argparse
import email
import re
import sys
from email import policy
from email.utils import parseaddr
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlparse

URGENCY = [
    "urgent", "immediately", "act now", "verify now", "account suspended",
    "account will be closed", "within 24 hours", "final warning",
    "confirm your password", "unusual sign-in", "payment failed",
]
BRANDS = ["paypal", "microsoft", "google", "apple", "amazon", "netflix",
          "bank", "zenith", "gtbank", "access bank", "firstbank"]
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "rb.gy"}
RISKY_EXT = {".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js",
             ".jar", ".msi", ".iso", ".img", ".hta", ".lnk"}
MACRO_EXT = {".docm", ".xlsm", ".pptm"}


class LinkParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []          # (href, visible text)
        self._href = None
        self._text = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = dict(attrs).get("href", "")
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href, "".join(self._text).strip()))
            self._href = None


def domain(addr: str) -> str:
    return addr.rsplit("@", 1)[-1].lower().strip(" >") if "@" in addr else ""


def analyse(msg) -> list[tuple[int, str]]:
    """Return [(points, finding)] — higher points = more suspicious."""
    findings: list[tuple[int, str]] = []
    sender_name, sender_addr = parseaddr(msg.get("From", ""))
    reply_name, reply_addr = parseaddr(msg.get("Reply-To", ""))
    from_domain = domain(sender_addr)

    if reply_addr and domain(reply_addr) != from_domain:
        findings.append((25, f"Reply-To goes to a different domain "
                             f"({domain(reply_addr)}) than the sender ({from_domain})."))
    name_l = sender_name.lower()
    for brand in BRANDS:
        if brand in name_l and brand.replace(" ", "") not in from_domain.replace("-", ""):
            findings.append((25, f"Sender calls itself '{sender_name}' but the "
                                 f"address is {sender_addr} — possible impersonation."))
            break
    if sender_name and "@" in sender_name and domain(sender_name) != from_domain:
        findings.append((20, "Display name hides a different email address."))

    auth = (msg.get("Authentication-Results") or "").lower()
    for mech in ("spf", "dkim", "dmarc"):
        if f"{mech}=fail" in auth or f"{mech}=softfail" in auth:
            findings.append((25, f"{mech.upper()} authentication failed — the "
                                 f"sending server is not authorised for this domain."))
    if not auth:
        findings.append((10, "No Authentication-Results header — SPF/DKIM/DMARC "
                             "could not be verified from this file."))

    subject = msg.get("Subject", "")
    body_text, links, attachments = "", [], []
    for part in msg.walk():
        ctype = part.get_content_type()
        filename = part.get_filename()
        if filename:
            attachments.append(filename)
        elif ctype == "text/plain":
            body_text += part.get_content() if hasattr(part, "get_content") else ""
        elif ctype == "text/html":
            html = part.get_content() if hasattr(part, "get_content") else ""
            parser = LinkParser()
            parser.feed(html)
            links.extend(parser.links)
            body_text += re.sub(r"<[^>]+>", " ", html)
    for url in re.findall(r"https?://[^\s\"'<>]+", body_text):
        if url not in [h for h, _ in links]:
            links.append((url, ""))

    haystack = (subject + " " + body_text).lower()
    hits = [u for u in URGENCY if u in haystack]
    if hits:
        findings.append((15, f"Pressure language found: {', '.join(hits[:3])}. "
                             f"Attackers rush you so you do not check."))

    for href, text in links:
        host = (urlparse(href).hostname or "").lower()
        if not host:
            continue
        if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host):
            findings.append((25, f"Link points to a raw IP address ({host}), "
                                 f"not a named website."))
        if host.startswith("xn--") or ".xn--" in host:
            findings.append((25, f"Link uses a punycode domain ({host}) — often "
                                 f"a lookalike of a real site."))
        if host in SHORTENERS:
            findings.append((15, f"Shortened link ({host}) hides the real destination."))
        text_host = (urlparse(text).hostname or "").lower() if "://" in text or "." in text else ""
        if text_host and text_host != host:
            findings.append((30, f"Link text says {text_host} but actually goes "
                                 f"to {host}. Classic phishing trick."))

    for name in attachments:
        lower = name.lower()
        ext = "." + lower.rsplit(".", 1)[-1] if "." in lower else ""
        if ext in RISKY_EXT:
            findings.append((30, f"Risky attachment: {name} — executable-type file."))
        elif ext in MACRO_EXT:
            findings.append((20, f"Macro-enabled Office attachment: {name}."))
        elif lower.count(".") >= 2 and ext in {".pdf", ".doc", ".docx", ".zip"}:
            findings.append((15, f"Double-extension attachment: {name}."))
    return findings


def verdict(score: int) -> str:
    if score >= 50:
        return "DO NOT CLICK — treat as phishing. Report it, then delete it."
    if score >= 25:
        return "SUSPICIOUS — do not click links or open attachments. Verify via a known channel."
    if score > 0:
        return "SOME WARNING SIGNS — check the sender through a known channel before acting."
    return "No warning signs found by these checks. That is not a guarantee — stay alert."


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Flag a suspicious .eml file.")
    ap.add_argument("eml", help="path to the .eml file")
    args = ap.parse_args(argv)
    raw = Path(args.eml).read_bytes()
    msg = email.message_from_bytes(raw, policy=policy.default)
    findings = analyse(msg)
    score = sum(p for p, _ in findings)
    print(f"From:    {msg.get('From', '(unknown)')}")
    print(f"Subject: {msg.get('Subject', '(no subject)')}")
    print(f"Score:   {score}")
    for points, text in sorted(findings, reverse=True):
        print(f"  [+{points}] {text}")
    print(f"\nVerdict: {verdict(score)}")
    return 2 if score >= 50 else 1 if score >= 25 else 0


if __name__ == "__main__":
    sys.exit(main())
