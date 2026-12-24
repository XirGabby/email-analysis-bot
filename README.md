# email-analysis-bot

A small Python tool that reads a suspicious `.eml` file and tells you, in
plain words, whether to click — before you click.

It never opens links or attachments. Standard library only, no installs.

## Run it

```bash
python3 email_analysis.py samples/phishing-example.eml
```

```
Score:   195
  [+30] Link text says www.paypal.com but actually goes to 185.10.10.10...
  ...
Verdict: DO NOT CLICK — treat as phishing. Report it, then delete it.
```

Exit code: `2` = do not click, `1` = suspicious, `0` = no warning signs.

## What it checks

- **Sender spoofing** — display name claiming a brand the address does not
  belong to; Reply-To pointing at a different domain
- **Authentication** — SPF / DKIM / DMARC failures in
  `Authentication-Results`
- **Links** — link text that lies about the destination, raw-IP URLs,
  punycode lookalike domains, URL shorteners
- **Pressure language** — "urgent", "within 24 hours", "account will be
  closed" and friends
- **Attachments** — executable types, macro-enabled Office files,
  double extensions

Each finding carries points; the total maps to a plain-language verdict.
No warning signs is **not** a guarantee an email is safe.

## Tests

```bash
python3 -m unittest discover tests
```

## Roadmap

- Optional IOC enrichment (e.g. AbuseIPDB) — copy `.env.example` to `.env`
  and add your own key. Keys are never committed; `.env` is gitignored.
- Watch-a-mailbox mode that flags new mail automatically.

Built by [xirgabby](https://github.com/XirGabby) —
[Cyber Monarch](https://cyber-monarch.vercel.app).
