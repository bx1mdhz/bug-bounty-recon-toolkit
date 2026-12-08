# Bug Bounty Recon Toolkit v1

**Legal, passive reconnaissance for targets you own or have permission to test.**

A defensive Python toolkit that gathers public information about a target
before a security assessment: subdomains from DNS, open common ports,
technology fingerprinting from HTTP headers, and archived URLs from the
Wayback Machine. Everything is read-only — it only asks public questions,
it never attacks anything.

> ⚠️ **Legal warning — read this first.**
> Only run this toolkit against targets **you own** or have **written
> permission** to test (for example a bug bounty program scope that lists
> the domain). Recon without permission can be illegal. This tool contains
> **no exploit code, no vulnerability probing beyond passive headers/DNS,
> and no attack features**. Port checks are plain TCP connects to common
> ports (the same as a browser connecting) — they do not send exploit
> payloads and do not brute-force anything.

## What it collects

| Step | How (all passive) |
|---|---|
| Subdomain discovery | DNS lookups for names from a bundled wordlist (`data/subdomains.txt`) |
| Open common ports | TCP connect to 14 common ports (21, 22, 80, 443, 3306, …) — open/closed only |
| Tech-stack fingerprint | HTTP response headers (`Server`, `X-Powered-By`) + page hints (WordPress, PHP, Python, nginx, …) |
| Wayback Machine URLs | `web.archive.org` CDX API — old URLs of the domain (fails gracefully offline) |

One combined **Markdown report** is produced per run.

## Run it

```bash
cd bug-bounty-recon-toolkit
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python app.py
# Open http://127.0.0.1:3131
```

Enter a target you own (for example `example.com`) and click **Run recon**.

## CLI

```bash
python recon_cli.py run example.com
python recon_cli.py run example.com --no-wayback
python recon_cli.py run example.com --wordlist data/subdomains.txt
python recon_cli.py list
python recon_cli.py report 1 --output report.md
python recon_cli.py demo               # runs recon against example.com
```

## Files

| File | What it does |
|---|---|
| `app.py` | Flask web UI (run recon, history, reports) |
| `recon_cli.py` | Command-line interface (run / list / report) |
| `recon.py` | Recon logic: DNS, ports, fingerprint, Wayback |
| `db.py` | SQLite storage: targets, runs (`recon.db`) |
| `report.py` | Combined Markdown report builder |
| `data/subdomains.txt` | Bundled subdomain wordlist |
| `templates/`, `static/` | Web UI |
| `tests/test_recon.py` | Unit tests (pytest, local test server — no internet needed) |

## License

MIT — Mohamed Kadim, 2026. Defensive use only.

---

![Signature — KADIM Mohamed](static/signature.svg)

**BY: KADIM Mohamed**
