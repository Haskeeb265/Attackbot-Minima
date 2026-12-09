"""Local test target with intentionally vulnerable endpoints for engine validation.

Endpoints:
- /xss?q=<payload>     - Reflected XSS: echoes q back in HTML
- /sst?name=<payload>  - SSTI: renders payload as Jinja2 template
- /ssrf?url=<payload>  - Blind SSRF: server fetches the URL
- /xxe                 - XXE: POST body parsed as XML with external entities
- /sqli?id=<payload>   - Blind SQLi: time-based sleep
- /cmd?exec=<payload>  - Command injection: runs shell command
"""

from __future__ import annotations

import subprocess
import time
from flask import Flask, request, render_template_string

app = Flask(__name__)


@app.route("/xss")
def xss():
    q = request.args.get("q", "")
    return f"<html><body><div>Result: {q}</div></body></html>"


@app.route("/sst")
def sst():
    name = request.args.get("name", "guest")
    return render_template_string(f"Hello, {name}!")


@app.route("/ssrf", methods=["GET", "POST"])
def ssrf():
    url = request.args.get("url") or request.form.get("url", "")
    import urllib.request

    try:
        with urllib.request.urlopen(url, timeout=5) as resp:
            return resp.read().decode("utf-8", errors="replace")[:1000]
    except Exception as exc:
        return f"error: {exc}", 502


@app.route("/xxe", methods=["POST"])
def xxe():
    xml = request.get_data(as_text=True)
    import xml.etree.ElementTree as ET

    try:
        root = ET.fromstring(xml)
        return ET.tostring(root, encoding="unicode")
    except Exception as exc:
        return f"error: {exc}", 400


@app.route("/sqli")
def sqli():
    sleep = float(request.args.get("sleep", "0"))
    time.sleep(sleep)
    return f"slept {sleep}s"


@app.route("/cmd")
def cmd():
    exec_str = request.args.get("exec", "")
    result = subprocess.run(
        exec_str, shell=True, capture_output=True, text=True, timeout=5
    )
    return result.stdout or result.stderr or "ok"


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5555, debug=False)
