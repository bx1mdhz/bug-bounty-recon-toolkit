#!/usr/bin/env python3
"""Bug Bounty Recon Toolkit v1 — Flask web UI.

Defensive / legal only. Only run against targets you own or have written
permission to test. All recon is passive (DNS, TCP connects, HTTP headers,
Wayback Machine API) — no exploitation, no vulnerability probing.
"""
from flask import Flask, redirect, render_template, request, url_for

import db as dbmod
from recon import normalize_target, run_recon
from report import build_report_for_run

app = Flask(__name__)
app.secret_key = "recon-toolkit-local-only-change-me"


@app.route("/", methods=["GET"])
def index():
    targets = dbmod.list_targets()
    runs = dbmod.list_runs(limit=10)
    names = {t["id"]: t["target"] for t in targets}
    for run in runs:
        run["target"] = names.get(run["target_id"], "?")
    return render_template("index.html", targets=targets, runs=runs,
                           message=None)


@app.route("/run", methods=["POST"])
def do_run():
    target = normalize_target(request.form.get("target", "").strip())
    message = None
    run_id = None
    if not target:
        message = "Please enter a target domain."
    else:
        result = run_recon(target)
        target_id = dbmod.add_target(result["target"])
        run_id = dbmod.save_run(target_id, result)
        message = (f"Recon finished for {result['target']}: "
                   f"{len(result['subdomains'])} subdomain(s), "
                   f"{len(result['open_ports'])} open port(s), "
                   f"{len(result['wayback_urls'])} Wayback URL(s).")
    if run_id:
        return redirect(url_for("run_detail", run_id=run_id))
    targets = dbmod.list_targets()
    runs = dbmod.list_runs(limit=10)
    names = {t["id"]: t["target"] for t in targets}
    for run in runs:
        run["target"] = names.get(run["target_id"], "?")
    return render_template("index.html", targets=targets, runs=runs,
                           message=message)


@app.route("/run/<int:run_id>", methods=["GET"])
def run_detail(run_id):
    run = dbmod.get_run(run_id)
    if not run:
        return "Run not found.", 404
    target = dbmod.get_target(run["target_id"])
    return render_template("run.html", target=target, run=run)


@app.route("/report/<int:run_id>", methods=["GET"])
def report(run_id):
    md = build_report_for_run(run_id)
    if md is None:
        return "Run not found.", 404
    return md, 200, {
        "Content-Type": "text/markdown; charset=utf-8",
        "Content-Disposition": f"attachment; filename=recon-report-{run_id}.md",
    }


if __name__ == "__main__":
    print("Bug Bounty Recon Toolkit v1 — http://127.0.0.1:3131")
    print("Defensive use only: only recon targets you own or have permission for.")
    app.run(host="127.0.0.1", port=3131, debug=False)
