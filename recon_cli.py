#!/usr/bin/env python3
"""Bug Bounty Recon Toolkit — command-line interface.

Defensive / legal only: only run against targets you own or have written
permission to test (e.g. a bug bounty program scope listing the domain).

    python recon_cli.py run example.com
    python recon_cli.py run example.com --no-wayback
    python recon_cli.py list
    python recon_cli.py report 1 --output report.md
    python recon_cli.py demo               # runs recon against example.com
"""
import argparse
import sys

import db as dbmod
from recon import run_recon
from report import build_report_for_run


def main(argv=None):
    parser = argparse.ArgumentParser(description="Bug Bounty Recon Toolkit — passive recon only")
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="Run passive recon on a target you own")
    p_run.add_argument("target")
    p_run.add_argument("--wordlist", default=None)
    p_run.add_argument("--no-wayback", action="store_true",
                       help="Skip the Wayback Machine lookup")
    p_run.add_argument("--ports", default=None,
                       help="Comma-separated ports, e.g. 80,443,8080")

    sub.add_parser("list", help="List targets and recent runs")

    p_report = sub.add_parser("report", help="Markdown report for a run")
    p_report.add_argument("run_id", type=int)
    p_report.add_argument("--output", default=None)

    sub.add_parser("demo", help="Run recon against example.com")

    args = parser.parse_args(argv)

    if args.command == "run":
        ports = None
        if args.ports:
            ports = [int(p) for p in args.ports.split(",") if p.strip()]
        result = run_recon(args.target, wordlist_path=args.wordlist,
                           check_wayback=not args.no_wayback, ports=ports)
        target_id = dbmod.add_target(result["target"])
        run_id = dbmod.save_run(target_id, result)
        _print_summary(result, run_id)
    elif args.command == "demo":
        result = run_recon("example.com")
        target_id = dbmod.add_target(result["target"])
        run_id = dbmod.save_run(target_id, result)
        _print_summary(result, run_id)
    elif args.command == "list":
        targets = dbmod.list_targets()
        if not targets:
            print("No targets yet. Run: python recon_cli.py run example.com")
        for t in targets:
            runs = dbmod.list_runs(t["id"], limit=1)
            last = f" — last run {runs[0]['checked_at']}" if runs else ""
            print(f"[{t['id']}] {t['target']}{last}")
        print("\nRecent runs:")
        for r in dbmod.list_runs(limit=10):
            print(f"  run #{r['id']} — target #{r['target_id']} — "
                  f"{len(r['subdomains'])} subdomains, "
                  f"{len(r['open_ports'])} open ports — {r['checked_at']}")
    elif args.command == "report":
        md = build_report_for_run(args.run_id)
        if md is None:
            print(f"No run with id {args.run_id}.")
            return 1
        if args.output:
            open(args.output, "w", encoding="utf-8").write(md)
            print(f"Report written to {args.output}")
        else:
            print(md)
    return 0


def _print_summary(result, run_id):
    print(f"Recon run #{run_id} — {result['target']} at {result['checked_at']}")
    print(f"  Subdomains found: {len(result['subdomains'])}")
    for s in result["subdomains"]:
        print(f"    - {s['subdomain']} ({', '.join(s['ips'])})")
    print(f"  Open ports: {len(result['open_ports'])}")
    for p in result["open_ports"]:
        print(f"    - {p['port']}/{p['service']}")
    fp = result["fingerprint"] or {}
    if fp.get("error"):
        print(f"  Fingerprint: could not fetch site ({fp['error']})")
    else:
        print(f"  Fingerprint: HTTP {fp.get('status_code')} — "
              f"server: {fp.get('server') or 'not disclosed'} — "
              f"tech: {', '.join(fp.get('tech') or []) or 'none detected'}")
    print(f"  Wayback URLs: {len(result['wayback_urls'])}")


if __name__ == "__main__":
    sys.exit(main())
