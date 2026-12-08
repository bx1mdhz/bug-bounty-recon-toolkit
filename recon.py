#!/usr/bin/env python3
"""Bug Bounty Recon Toolkit — legal, passive reconnaissance only.

Only run against targets you own or have written permission to test
(e.g. a bug bounty program scope that lists the domain).

Everything here is read-only: DNS lookups, plain TCP connects to common
ports (open/closed only, no payloads), HTTP headers, and the public
Wayback Machine API. No exploit code, no vulnerability probing beyond
passive headers/DNS, no brute-forcing of any kind.
"""
import socket
from datetime import datetime, timezone
from pathlib import Path

import requests

USER_AGENT = "Bug-Bounty-Recon-Toolkit/1.0 (passive recon; authorized targets only)"

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
    3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis",
    8080: "HTTP-alt", 8443: "HTTPS-alt",
}

DEFAULT_WORDLIST = Path(__file__).parent / "data" / "subdomains.txt"


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def normalize_target(target):
    """Strip scheme and path: 'https://sub.example.com/x' -> 'sub.example.com'."""
    target = target.strip().lower()
    if "://" in target:
        target = target.split("://", 1)[1]
    return target.split("/")[0]


def is_ip(host):
    try:
        socket.inet_aton(host)
        return True
    except OSError:
        return False


def load_wordlist(path=None):
    """Load the bundled subdomain wordlist (one name per line)."""
    path = Path(path) if path else DEFAULT_WORDLIST
    words = []
    for line in path.read_text(encoding="utf-8").splitlines():
        word = line.strip()
        if word and not word.startswith("#"):
            words.append(word)
    return words


def _default_resolver(host):
    infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
    return sorted({info[4][0] for info in infos})


def discover_subdomains(domain, wordlist, resolver=None):
    """DNS subdomain discovery from a wordlist.

    Returns a list of {"subdomain": ..., "ips": [...]} for names that
    resolve. `resolver` is an injectable function(host) -> [ips] (used
    by the tests); the default is a plain DNS lookup.
    """
    resolve = resolver or _default_resolver
    found = []
    for word in wordlist:
        name = f"{word}.{domain}"
        try:
            ips = resolve(name)
        except (socket.gaierror, OSError):
            continue
        if ips:
            found.append({"subdomain": name, "ips": list(ips)})
    return found


def scan_ports(host, ports=None, timeout=0.5):
    """Check common ports with a plain TCP connect (open/closed only).

    Returns a list of {"port": ..., "service": ..., "status": "open"|"closed"}.
    No payload is ever sent.
    """
    ports = ports if ports is not None else sorted(COMMON_PORTS)
    results = []
    for port in ports:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            status = "open" if sock.connect_ex((host, port)) == 0 else "closed"
        except OSError:
            status = "closed"
        finally:
            sock.close()
        results.append({"port": port,
                        "service": COMMON_PORTS.get(port, "unknown"),
                        "status": status})
    return results


def fingerprint(url, timeout=10):
    """Tech-stack fingerprinting from HTTP headers and page hints.

    One GET request; reads only what the server voluntarily sends.
    Returns a dict with server banner, headers of interest, guessed
    technologies and cookies. Never raises.
    """
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    result = {"url": url, "status_code": None, "server": None,
              "powered_by": None, "tech": [], "cookies": [],
              "headers": {}, "error": None}
    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT})
    try:
        resp = session.get(url, timeout=timeout, allow_redirects=True)
    except requests.RequestException as exc:
        # Plain HTTP fallback (many local/test targets have no TLS).
        if url.startswith("https://"):
            return fingerprint("http://" + url[len("https://"):], timeout=timeout)
        result["error"] = str(exc)
        return result
    result["status_code"] = resp.status_code
    headers = {k.lower(): v for k, v in resp.headers.items()}
    for key in ("server", "x-powered-by", "x-aspnet-version",
                "x-generator", "cf-ray", "strict-transport-security",
                "content-security-policy"):
        if key in headers:
            result["headers"][key] = headers[key]
    result["server"] = headers.get("server")
    result["powered_by"] = headers.get("x-powered-by")
    result["cookies"] = list(resp.cookies.keys())
    body = (resp.text or "").lower()
    server = (result["server"] or "").lower()
    powered = (result["powered_by"] or "").lower()
    tech = []
    if "wp-content" in body or "wp-includes" in body or "wordpress" in body:
        tech.append("WordPress")
    if "php" in powered or "php" in server:
        tech.append("PHP")
    if "python" in server or "werkzeug" in server or "gunicorn" in server:
        tech.append("Python")
    if "nginx" in server:
        tech.append("nginx")
    if "apache" in server:
        tech.append("Apache")
    if "cloudflare" in server or "cf-ray" in headers:
        tech.append("Cloudflare")
    if "jquery" in body:
        tech.append("jQuery")
    if "__next_data__" in body or "next.js" in body:
        tech.append("Next.js")
    if "react" in body and ("react-dom" in body or "reactjs" in body):
        tech.append("React")
    if headers.get("x-generator", "").lower().startswith("drupal"):
        tech.append("Drupal")
    if "joomla" in body:
        tech.append("Joomla")
    result["tech"] = sorted(set(tech))
    return result


def wayback_urls(domain, timeout=15, limit=50):
    """Archived URLs for a domain from the Wayback Machine CDX API.

    Public API, read-only. Returns a list of URLs (possibly empty) and
    never raises — offline or API failure means an empty list.
    """
    api = ("https://web.archive.org/cdx/search/cdx"
           f"?url=*.{domain}/*&output=json&fl=original"
           f"&collapse=urlkey&limit={limit}")
    try:
        resp = requests.get(api, timeout=timeout,
                            headers={"User-Agent": USER_AGENT})
        resp.raise_for_status()
        data = resp.json()
    except Exception:  # noqa: BLE001 - offline/API failure -> no URLs
        return []
    urls = []
    for row in data[1:]:  # first row is the header ["original"]
        if row:
            urls.append(row[0])
    return urls


def run_recon(target, wordlist_path=None, timeout=10, check_wayback=True,
              ports=None, resolver=None):
    """Run the full passive recon for one target. Returns a plain dict."""
    target = normalize_target(target)
    host = target.split(":")[0]
    wordlist = load_wordlist(wordlist_path)
    result = {
        "target": target,
        "checked_at": _now(),
        "subdomains": [],
        "open_ports": [],
        "fingerprint": None,
        "wayback_urls": [],
    }
    if not is_ip(host):
        result["subdomains"] = discover_subdomains(host, wordlist,
                                                   resolver=resolver)
    result["open_ports"] = [p for p in scan_ports(host, ports=ports)
                            if p["status"] == "open"]
    result["fingerprint"] = fingerprint(target, timeout=timeout)
    if check_wayback and not is_ip(host):
        result["wayback_urls"] = wayback_urls(host, timeout=timeout)
    return result
