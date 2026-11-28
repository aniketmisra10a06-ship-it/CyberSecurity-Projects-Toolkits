"""
fixed_app.py
------------
SECURE version of the ping tool from vulnerable_app.py.

Fixes applied:
  1. Input validation: the `host` parameter MUST parse as a valid IP
     address (via the `ipaddress` stdlib module) OR match a strict
     hostname allowlist regex. Anything else is rejected with HTTP 400
     before any command is ever built.
  2. No shell: the ping command is invoked via `subprocess.run` with a
     LIST of arguments and `shell=False` (the default, but shown
     explicitly). There is no shell to interpret `;`, `&&`, `|`, backticks,
     `$()`, etc. Even if validation were somehow bypassed, the extra text
     would be passed as a single, inert argument to `ping`, not interpreted
     as additional shell syntax.

This demonstrates that the exact same injection payloads that work against
vulnerable_app.py are rejected or neutralized here.
"""

import ipaddress
import platform
import re
import subprocess

from flask import Flask, request, render_template_string, jsonify

app = Flask(__name__)

# Strict hostname allowlist: labels of letters/digits/hyphens separated by
# dots, no leading/trailing hyphen, 1-253 chars overall. No shell
# metacharacters are possible in a string that matches this pattern.
HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)

PAGE = """
<!doctype html>
<title>Fixed Ping Tool (Command Injection Lab)</title>
<h1>Fixed Ping Tool</h1>
<p style="color:darkgreen"><b>Secure demo &mdash; input is validated and the
shell is never invoked.</b></p>
<form method="POST" action="/ping">
  <label>Host/IP to ping:
    <input type="text" name="host" value="{{ host|default('') }}" size="40">
  </label>
  <input type="submit" value="Ping">
</form>
{% if error %}
  <h3 style="color:red">Rejected:</h3>
  <pre>{{ error }}</pre>
{% endif %}
{% if output is not none %}
  <h3>Output:</h3>
  <pre>{{ output }}</pre>
{% endif %}
<hr>
<p>Try a normal host like <code>127.0.0.1</code>, or the same injection
payload used against the vulnerable app
(<code>127.0.0.1; cat secret_demo.txt</code>) &mdash; it will be rejected.</p>
"""


def is_allowed_host(value: str) -> bool:
    """Return True only if value is a valid IP address or a strictly
    well-formed hostname. No shell metacharacters can survive this check."""
    if not value or len(value) > 253:
        return False
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        pass
    return bool(HOSTNAME_RE.match(value))


@app.route("/", methods=["GET"])
def index():
    return render_template_string(PAGE, output=None, error=None)


@app.route("/ping", methods=["POST", "GET"])
def ping():
    host = request.values.get("host", "")

    if not host:
        return render_template_string(PAGE, output=None, error=None)

    # --- FIX 1: allowlist validation BEFORE anything else happens ---
    if not is_allowed_host(host):
        error = (
            f"Invalid host {host!r}: must be a valid IP address or a "
            "well-formed hostname (letters, digits, hyphens, dots only). "
            "Request rejected before any command was executed."
        )
        # Return 400 so automated clients/tests can detect the rejection.
        return render_template_string(PAGE, output=None, error=error, host=host), 400

    # --- FIX 2: no shell, arguments passed as a list ---
    count_flag = "-n" if platform.system().lower().startswith("win") else "-c"
    argv = ["ping", count_flag, "1", host]

    try:
        result = subprocess.run(
            argv,
            shell=False,  # explicit: no shell is ever spawned
            capture_output=True,
            timeout=10,
            text=True,
        )
        output = (result.stdout or "") + (result.stderr or "")
    except Exception as e:  # pragma: no cover - demo only
        output = f"Error executing command: {e}"

    return render_template_string(PAGE, output=output, error=None, host=host)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001, debug=True)
