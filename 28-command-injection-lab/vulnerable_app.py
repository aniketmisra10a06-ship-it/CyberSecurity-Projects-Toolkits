"""
vulnerable_app.py
-----------------
INTENTIONALLY VULNERABLE Flask application for Command Injection training.

DO NOT deploy this anywhere except localhost, on your own isolated machine,
for educational purposes. This app builds an OS shell command by naive
string concatenation of untrusted user input and executes it with
`shell=True`. This is a classic, critical-severity OS Command Injection
vulnerability (comparable in spirit to the DVWA "Command Injection" / ping
exercise).

See README.md and SECURITY.md before running this anywhere but a local,
isolated environment.
"""

import os
import platform
import subprocess

from flask import Flask, request, render_template_string

app = Flask(__name__)

PAGE = """
<!doctype html>
<title>Vulnerable Ping Tool (Command Injection Lab)</title>
<h1>Vulnerable Ping Tool</h1>
<p style="color:darkred"><b>Educational demo only &mdash; this endpoint is
intentionally vulnerable to OS command injection.</b></p>
<form method="POST" action="/ping">
  <label>Host/IP to ping:
    <input type="text" name="host" value="{{ host|default('') }}" size="40">
  </label>
  <input type="submit" value="Ping">
</form>
{% if output is not none %}
  <h3>Command executed:</h3>
  <pre>{{ cmd }}</pre>
  <h3>Output:</h3>
  <pre>{{ output }}</pre>
{% endif %}
<hr>
<p>Try a normal host like <code>127.0.0.1</code>, or an injection payload
like <code>127.0.0.1; cat secret_demo.txt</code>.</p>
"""


@app.route("/", methods=["GET"])
def index():
    return render_template_string(PAGE, output=None)


@app.route("/ping", methods=["POST", "GET"])
def ping():
    # Accept the host from form POST or query string GET for easy curl testing.
    host = request.values.get("host", "")

    if not host:
        return render_template_string(PAGE, output=None)

    # --- VULNERABLE CODE ---
    # The user-supplied `host` value is concatenated directly into a shell
    # command string. Because shell=True is used, the shell will happily
    # interpret metacharacters such as ; | & && || ` $() etc, allowing an
    # attacker to chain arbitrary additional commands onto the ping.
    #
    # Example payloads (safe against this lab only):
    #   127.0.0.1; cat secret_demo.txt
    #   127.0.0.1 && cat secret_demo.txt
    #   127.0.0.1 | whoami
    count_flag = "-n" if platform.system().lower().startswith("win") else "-c"
    cmd = "ping " + count_flag + " 1 " + host  # <-- naive string concatenation

    try:
        output = subprocess.check_output(
            cmd, shell=True, stderr=subprocess.STDOUT, timeout=10
        ).decode("utf-8", errors="replace")
    except subprocess.CalledProcessError as e:
        output = e.output.decode("utf-8", errors="replace")
    except Exception as e:  # pragma: no cover - demo only
        output = f"Error executing command: {e}"

    return render_template_string(PAGE, output=output, cmd=cmd, host=host)


if __name__ == "__main__":
    # Bind to localhost ONLY. Never bind this intentionally vulnerable app
    # to 0.0.0.0 or expose it to any network beyond your own machine.
    app.run(host="127.0.0.1", port=5000, debug=True)
