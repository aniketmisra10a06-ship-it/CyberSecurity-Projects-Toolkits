"""
Phishing Simulation & Awareness Training — demo app.

IMPORTANT / SCOPE
------------------
This is an EDUCATIONAL tool for an organization's own security-awareness
program, used ONLY against that organization's own, informed employees under
a sanctioned training program. It must never be pointed at anyone outside
such an authorized program. See README.md and SECURITY.md for the full
"Scope & Authorization" section before using or adapting this code.

KEY SAFETY PROPERTY
--------------------
When a trainee submits the simulated login form, this app does NOT store the
submitted password (or username) anywhere. It only records that a submission
event happened, for which campaign, and when. Search this file for
"SAFETY:" comments that mark every place this guarantee is enforced.
"""

import os
import sqlite3
import uuid
from datetime import datetime, timezone
from functools import wraps

from flask import (
    Flask,
    abort,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
INSTANCE_DIR = os.path.join(BASE_DIR, "instance")
DB_PATH = os.path.join(INSTANCE_DIR, "training_events.sqlite3")

# Fictional brand used for the simulated login page. This is intentionally a
# made-up, generic placeholder name — it must NEVER be swapped for the name,
# logo, colors, or layout of a real company. See README "Scope &
# Authorization" section.
FICTIONAL_BRAND = "Northwind Example Corp"

# Demo-only hardcoded trainer/admin password.
# CHANGE THIS BEFORE ANY REAL USE. In a real deployment this must come from
# an environment variable / secrets manager and be behind proper auth (SSO,
# MFA), never a single shared hardcoded string. See SECURITY.md.
ADMIN_PASSWORD = os.environ.get("TRAINER_DEMO_PASSWORD", "change-me-training-2026")

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY", "dev-only-not-for-real-use")

# A small set of demo campaigns so the dashboard has something to group by.
# In a fuller build these would be created/managed by the trainer; here they
# are seeded so the simulator is immediately usable end-to-end.
DEFAULT_CAMPAIGNS = [
    {"slug": "q4-finance-team", "name": "Q4 Finance Team Awareness Test"},
    {"slug": "new-hire-onboarding", "name": "New Hire Onboarding Training"},
]


# ---------------------------------------------------------------------------
# Database helpers
# ---------------------------------------------------------------------------

def get_db():
    if "db" not in g:
        os.makedirs(INSTANCE_DIR, exist_ok=True)
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    os.makedirs(INSTANCE_DIR, exist_ok=True)
    db = sqlite3.connect(DB_PATH)
    # SAFETY: this table schema has NO column for username/password/credential
    # content of any kind. It only ever stores: an id, a campaign slug, an
    # event type, and a timestamp. There is nowhere in this schema that a
    # submitted password could even be written.
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS training_events (
            id TEXT PRIMARY KEY,
            campaign_slug TEXT NOT NULL,
            event_type TEXT NOT NULL,   -- 'page_view' or 'form_submit'
            created_at TEXT NOT NULL
        )
        """
    )
    db.commit()
    db.close()


def log_event(campaign_slug: str, event_type: str) -> None:
    """Record ONLY that an event happened — never any submitted content.

    SAFETY: Callers must never pass credential text into this function.
    Its signature intentionally accepts no username/password parameter at
    all, so there is no way to accidentally log one here.
    """
    db = get_db()
    db.execute(
        "INSERT INTO training_events (id, campaign_slug, event_type, created_at) "
        "VALUES (?, ?, ?, ?)",
        (
            str(uuid.uuid4()),
            campaign_slug,
            event_type,
            datetime.now(timezone.utc).isoformat(),
        ),
    )
    db.commit()


def campaign_lookup():
    return {c["slug"]: c["name"] for c in DEFAULT_CAMPAIGNS}


# ---------------------------------------------------------------------------
# Trainer auth (very simple demo gate — see SECURITY.md)
# ---------------------------------------------------------------------------

def trainer_login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("is_trainer"):
            return redirect(url_for("trainer_login"))
        return view(*args, **kwargs)

    return wrapped


# ---------------------------------------------------------------------------
# Trainee-facing routes (the simulated phishing page)
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    return redirect(url_for("simulate", campaign_slug=DEFAULT_CAMPAIGNS[0]["slug"]))


@app.route("/simulate/<campaign_slug>")
def simulate(campaign_slug):
    campaigns = campaign_lookup()
    if campaign_slug not in campaigns:
        abort(404)
    log_event(campaign_slug, "page_view")
    return render_template(
        "fake_login.html",
        brand=FICTIONAL_BRAND,
        campaign_slug=campaign_slug,
        campaign_name=campaigns[campaign_slug],
    )


@app.route("/simulate/<campaign_slug>/submit", methods=["POST"])
def submit(campaign_slug):
    campaigns = campaign_lookup()
    if campaign_slug not in campaigns:
        abort(404)

    # SAFETY: We deliberately read the submitted form fields only to discard
    # them immediately below. We never assign them to a variable that is
    # written to a file, database, log line, or sent anywhere. The only
    # thing persisted is the fact that a submission occurred.
    _ = request.form.get("username")  # read and intentionally discarded
    _ = request.form.get("password")  # read and intentionally discarded
    # (No logging, no file write, no network call happens with the values
    # above. They go out of scope and are garbage collected.)

    log_event(campaign_slug, "form_submit")

    return render_template(
        "teaching_moment.html",
        brand=FICTIONAL_BRAND,
        campaign_name=campaigns[campaign_slug],
    )


# ---------------------------------------------------------------------------
# Trainer dashboard routes
# ---------------------------------------------------------------------------

@app.route("/trainer/login", methods=["GET", "POST"])
def trainer_login():
    error = None
    if request.method == "POST":
        submitted = request.form.get("admin_password", "")
        if submitted == ADMIN_PASSWORD:
            session["is_trainer"] = True
            return redirect(url_for("dashboard"))
        error = "Incorrect demo admin password."
    return render_template("trainer_login.html", error=error)


@app.route("/trainer/logout")
def trainer_logout():
    session.pop("is_trainer", None)
    return redirect(url_for("trainer_login"))


@app.route("/trainer/dashboard")
@trainer_login_required
def dashboard():
    db = get_db()
    campaigns = DEFAULT_CAMPAIGNS
    stats = []
    for c in campaigns:
        row_views = db.execute(
            "SELECT COUNT(*) AS n FROM training_events WHERE campaign_slug=? AND event_type='page_view'",
            (c["slug"],),
        ).fetchone()
        row_submits = db.execute(
            "SELECT COUNT(*) AS n FROM training_events WHERE campaign_slug=? AND event_type='form_submit'",
            (c["slug"],),
        ).fetchone()
        last_event = db.execute(
            "SELECT created_at FROM training_events WHERE campaign_slug=? ORDER BY created_at DESC LIMIT 1",
            (c["slug"],),
        ).fetchone()
        views = row_views["n"]
        submits = row_submits["n"]
        rate = (submits / views * 100) if views else 0.0
        stats.append(
            {
                "slug": c["slug"],
                "name": c["name"],
                "views": views,
                "submits": submits,
                "click_through_rate": round(rate, 1),
                "last_event": last_event["created_at"] if last_event else "—",
            }
        )
    return render_template("dashboard.html", stats=stats)


# ---------------------------------------------------------------------------
# Entrypoint
# ---------------------------------------------------------------------------

init_db()

if __name__ == "__main__":
    app.run(debug=True, port=5000)
