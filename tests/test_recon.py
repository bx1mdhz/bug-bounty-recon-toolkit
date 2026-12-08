"""Tests for the Bug Bounty Recon Toolkit v1.

Uses a local HTTP server in a thread and injected fake resolvers — no
internet, no real target touched.
"""
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import requests

sys.path.insert(0, str(Path(__file__).parent.parent))

import db as dbmod  # noqa: E402
import recon_cli  # noqa: E402
import recon as reconmod  # noqa: E402
from recon import (  # noqa: E402
    discover_subdomains,
    fingerprint,
    is_ip,
    load_wordlist,
    normalize_target,
    run_recon,
    scan_ports,
    wayback_urls,
)
from report import build_markdown  # noqa: E402

PAGE = ("<html><head><title>Test</title></head><body>"
        "<h1>Hello</h1><script src='/jquery.min.js'></script>"
        "<!-- wp-content/themes/test --></body></html>")


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        data = PAGE.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("X-Powered-By", "PHP/8.1.0")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield httpd.server_address[1]
    httpd.shutdown()


@pytest.fixture
def db(tmp_path):
    return str(tmp_path / "test.db")


def test_normalize_target():
    assert normalize_target("https://sub.example.com/path") == "sub.example.com"
    assert normalize_target("EXAMPLE.COM") == "example.com"
    assert normalize_target("example.com:8080") == "example.com:8080"


def test_is_ip():
    assert is_ip("127.0.0.1") is True
    assert is_ip("example.com") is False


def test_load_wordlist():
    words = load_wordlist()
    assert len(words) >= 50
    assert "www" in words and "api" in words and "admin" in words
    assert all(w == w.strip() and w for w in words)


def test_discover_subdomains_fake_resolver():
    def fake_resolver(host):
        if host in ("www.example.com", "api.example.com"):
            return ["93.184.216.34"]
        raise OSError("NXDOMAIN")

    found = discover_subdomains("example.com", ["www", "api", "nope"],
                                resolver=fake_resolver)
    assert [f["subdomain"] for f in found] == ["www.example.com", "api.example.com"]
    assert found[0]["ips"] == ["93.184.216.34"]


def test_scan_ports_local_server(server):
    results = scan_ports("127.0.0.1", ports=[server, 59998])
    by_port = {r["port"]: r["status"] for r in results}
    assert by_port[server] == "open"
    assert by_port[59998] == "closed"
    assert results[0]["service"] in ("unknown", "HTTP", "HTTP-alt")


def test_fingerprint_local_server(server):
    fp = fingerprint(f"http://127.0.0.1:{server}")
    assert fp["status_code"] == 200
    assert fp["error"] is None
    assert fp["server"] and "Python" in fp["server"]
    assert "Python" in fp["tech"]
    assert "PHP" in fp["tech"]  # X-Powered-By: PHP/8.1.0
    assert "WordPress" in fp["tech"]  # wp-content hint in the page
    assert "jQuery" in fp["tech"]


def test_fingerprint_unreachable_graceful():
    fp = fingerprint("http://127.0.0.1:9")
    assert fp["status_code"] is None
    assert fp["error"]
    assert fp["tech"] == []


def test_wayback_offline_graceful(monkeypatch):
    def boom(*args, **kwargs):
        raise requests.ConnectionError("offline")

    monkeypatch.setattr(requests, "get", boom)
    assert wayback_urls("example.com") == []


def test_wayback_parses_response(monkeypatch):
    class Resp:
        def raise_for_status(self):
            pass

        def json(self):
            return [["original"],
                    ["http://example.com/old-page"],
                    ["https://example.com/other"]]

    monkeypatch.setattr(requests, "get", lambda *a, **k: Resp())
    assert wayback_urls("example.com") == [
        "http://example.com/old-page", "https://example.com/other"]


def test_run_recon_local_server(server):
    def empty_resolver(host):
        raise OSError("NXDOMAIN")

    result = run_recon(f"127.0.0.1:{server}", check_wayback=False,
                       ports=[server, 59998], resolver=empty_resolver)
    assert result["target"] == f"127.0.0.1:{server}"
    assert result["subdomains"] == []  # IP target: no subdomain discovery
    assert [p["port"] for p in result["open_ports"]] == [server]
    assert result["fingerprint"]["status_code"] == 200
    assert "Python" in result["fingerprint"]["tech"]
    assert result["wayback_urls"] == []


def test_db_roundtrip_and_report(db, server):
    target_id = dbmod.add_target("example.com", path=db)
    assert target_id
    assert dbmod.add_target("example.com", path=db) == target_id
    result = run_recon(f"127.0.0.1:{server}", check_wayback=False,
                       ports=[server], resolver=lambda h: (_ for _ in ()).throw(OSError()))
    run_id = dbmod.save_run(target_id, result, path=db)
    run = dbmod.get_run(run_id, path=db)
    assert run["target_id"] == target_id
    assert run["fingerprint"]["status_code"] == 200
    assert [p["port"] for p in run["open_ports"]] == [server]
    assert len(dbmod.list_runs(path=db)) == 1
    target = dbmod.get_target(target_id, path=db)
    md = build_markdown(target, run)
    assert "example.com" in md
    assert "Python" in md
    assert "KADIM Mohamed" in md


def test_cli_run_list_report(db, server, tmp_path, monkeypatch):
    monkeypatch.setattr(dbmod, "DB_PATH", Path(db))
    assert recon_cli.main(["run", f"127.0.0.1:{server}", "--no-wayback",
                           "--ports", str(server)]) == 0
    assert recon_cli.main(["list"]) == 0
    runs = dbmod.list_runs(path=db)
    assert len(runs) == 1
    out = tmp_path / "report.md"
    assert recon_cli.main(["report", str(runs[0]["id"]),
                           "--output", str(out)]) == 0
    assert "127.0.0.1" in out.read_text()
    assert "Open ports" in out.read_text()


def test_flask_index_and_run(monkeypatch, tmp_path, server):
    import app as appmod

    monkeypatch.setattr(dbmod, "DB_PATH", tmp_path / "web.db")
    monkeypatch.setattr(reconmod, "wayback_urls", lambda *a, **k: [])
    client = appmod.app.test_client()
    resp = client.get("/")
    assert resp.status_code == 200
    assert b"Bug Bounty Recon Toolkit" in resp.data
    assert b"KADIM Mohamed" in resp.data
    resp = client.post("/run", data={"target": f"127.0.0.1:{server}"},
                       follow_redirects=True)
    assert resp.status_code == 200
    assert b"Python" in resp.data
    assert b"Wayback" in resp.data
