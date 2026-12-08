#!/usr/bin/env python3
"""Combined Markdown report builder for the Bug Bounty Recon Toolkit."""
import db as dbmod


def build_markdown(target, run):
    fp = run.get("fingerprint") or {}
    lines = [
        "# Bug Bounty Recon Report",
        "",
        f"- **Target:** {target['target']}",
        f"- **Checked at:** {run['checked_at']}",
        f"- **Subdomains found:** {len(run['subdomains'])}",
        f"- **Open ports:** {len(run['open_ports'])}",
        f"- **Archived URLs (Wayback):** {len(run['wayback_urls'])}",
        "",
        "## Subdomains",
        "",
    ]
    if run["subdomains"]:
        for s in run["subdomains"]:
            lines.append(f"- {s['subdomain']} ({', '.join(s['ips'])})")
    else:
        lines.append("None found from the bundled wordlist.")
    lines += ["", "## Open ports", ""]
    if run["open_ports"]:
        for p in run["open_ports"]:
            lines.append(f"- {p['port']}/{p['service']} — open")
    else:
        lines.append("No common ports open.")
    lines += ["", "## Tech-stack fingerprint", ""]
    if fp.get("error"):
        lines.append(f"Could not fetch the site: {fp['error']}")
    else:
        lines.append(f"- **URL:** {fp.get('url')}")
        lines.append(f"- **HTTP status:** {fp.get('status_code')}")
        lines.append(f"- **Server:** {fp.get('server') or 'not disclosed'}")
        lines.append(f"- **X-Powered-By:** {fp.get('powered_by') or 'not disclosed'}")
        lines.append(f"- **Technologies:** {', '.join(fp.get('tech') or []) or 'none detected'}")
        lines.append(f"- **Cookies:** {', '.join(fp.get('cookies') or []) or 'none'}")
        if fp.get("headers"):
            lines.append("- **Headers of interest:**")
            for k, v in fp["headers"].items():
                lines.append(f"  - {k}: {v}")
    lines += ["", "## Wayback Machine URLs", ""]
    if run["wayback_urls"]:
        for url in run["wayback_urls"][:100]:
            lines.append(f"- {url}")
        if len(run["wayback_urls"]) > 100:
            lines.append(f"- …and {len(run['wayback_urls']) - 100} more")
    else:
        lines.append("None found (or the Wayback Machine was unreachable).")
    lines += ["",
              "_Passive recon only, for targets you own or have written "
              "permission to test. No exploitation, no vulnerability probing. "
              "BY: KADIM Mohamed._"]
    return "\n".join(lines)


def build_report_for_run(run_id, path=None):
    run = dbmod.get_run(run_id, path=path)
    if not run:
        return None
    target = dbmod.get_target(run["target_id"], path=path)
    return build_markdown(target, run)
