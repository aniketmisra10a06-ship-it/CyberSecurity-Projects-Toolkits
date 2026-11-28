# Phishing Simulation & Awareness Training (Demo)

A small Flask application that lets an organization's security team run an
internal **phishing-awareness training exercise**: send authorized employees
a link to a clearly-labeled, fictional-brand "simulated login page," record
only *whether* they clicked/submitted it, and show them an educational
teaching screen instead of harvesting anything real. This is the same
legitimate category of product sold commercially by vendors like
[GoPhish](https://getgophish.com/) (open source) and
[KnowBe4](https://www.knowbe4.com/) (commercial) — this repo is a minimal,
educational illustration of the idea, not a replacement for either.

> ## ⚠️ Scope & Authorization — Read First
>
> **This tool is for use ONLY by an organization's own security team, testing
> its own employees, under a documented, management-authorized internal
> security-awareness training program.** It must **never** be used against
> people outside that authorized program — not acquaintances, not customers,
> not anyone who has not been enrolled by their own organization.
>
> - **It is not a real phishing kit.** It does not clone any real company's
>   brand, and it does not exfiltrate credentials anywhere (see "Safety
>   properties" below).
> - **Unauthorized phishing of real people is illegal and harmful.** In the
>   US and most jurisdictions, sending deceptive login pages to people who
>   have not consented, intercepting what they type, or impersonating a real
>   company's brand to collect credentials can implicate computer fraud and
>   abuse laws (e.g. the U.S. Computer Fraud and Abuse Act), wiretap/
>   electronic-interception statutes, and wire/identity fraud statutes —
>   independent of whether any money changes hands. Even when run internally,
>   a poorly-scoped or poorly-communicated exercise can damage employee trust
>   in security teams and IT communications; always run this under HR/legal
>   sign-off, with a clear internal policy, and generally with advance
>   notice to leadership (if not to all participants) that such exercises
>   occur.
> - **A banner is not a security boundary.** The bright yellow "TRAINING
>   SIMULATION" banner on every page (see below) is meant to make the
>   exercise unmistakable to an informed trainee. It is implemented in plain
>   HTML — nothing stops someone from copying this code, deleting the banner,
>   swapping in a real company's logo, and pointing it at the public. **If
>   you do that, this is no longer a training tool — it is a phishing kit,
>   and doing so without authorization is both unethical and illegal.** Treat
>   this code, and any fork of it, as sensitive: keep it inside your
>   authorized training program, do not publish a "branded" variant, and do
>   not hand working copies to anyone outside your security team.
> - **For production use, use a maintained, purpose-built platform**, such as
>   the open-source [GoPhish](https://getgophish.com/) or the commercial
>   [KnowBe4](https://www.knowbe4.com/) platform, both of which include
>   consent/authorization workflows, audit logging, and are built and
>   maintained for this exact use case. This repo is a learning project, not
>   a hardened product.

## What is phishing, and why does awareness training matter?

Phishing is a social-engineering attack where someone is tricked — usually
via a deceptive email, message, or fake website — into giving up credentials,
clicking a malicious link, or taking an action (like a wire transfer) they
would not otherwise take. It remains one of the most common ways real
organizations get breached, because it targets people rather than software.
Security-awareness training programs periodically send employees *simulated*
phishing messages/pages (with no real risk attached) so they can:

- Practice recognizing phishing cues (urgency, mismatched domains,
  unexpected credential requests, etc.) in a safe context.
- Give the security team real metrics (click-through rate per campaign) to
  show whether training is improving over time.
- Build a "report suspicious emails" habit, rather than punishing individual
  mistakes.

## Feature list

- Simulated login page using a clearly **fictional** brand ("Northwind
  Example Corp") — not a copy of any real company's name, logo, colors, or
  layout.
- A persistent, high-contrast **"TRAINING SIMULATION"** banner at the top
  *and* bottom of every page the trainee sees, including the login page and
  the teaching page.
- Submitting the simulated login form **never stores the typed username or
  password anywhere** — not in the database, not in a log file, not over the
  network. Only an event (`page_view` or `form_submit`), a campaign slug, and
  a UTC timestamp are recorded, to a local SQLite file.
- An educational **"teaching moment" page** shown immediately after
  submission, explaining what real-world cues the trainee should have
  noticed, and what to do if they ever fall for a real phishing attempt.
- A minimal **trainer dashboard**, protected by a hardcoded demo password,
  showing aggregate click-through stats per campaign (views, submits,
  click-through rate, last event time) — no individual trainee identities or
  typed content, just counts.

## How it works (architecture)

```
app.py                  Flask application: routes, SQLite event logging, trainer auth
templates/
  _banner.html          The shared "TRAINING SIMULATION" banner, included on every page
  fake_login.html        The fictional-brand simulated login page
  teaching_moment.html  Shown after the trainee submits the form
  trainer_login.html    Simple password gate for the trainer dashboard
  dashboard.html         Aggregate per-campaign stats table
static/style.css         Minimal, brand-neutral styling
instance/                Created at runtime; holds the local SQLite event DB (gitignored)
```

Flow:

1. A trainer shares a link like `/simulate/q4-finance-team` with enrolled,
   informed participants of an authorized program (or, in a fuller build,
   this would be emailed as part of a simulated phishing message).
2. Visiting the link logs a `page_view` event for that campaign and renders
   the fictional-brand login page with the training banner.
3. If the trainee enters anything and clicks "Sign In," the form POSTs to
   `/simulate/<campaign>/submit`. The server reads the submitted fields only
   to immediately discard them (see `app.py`, marked with `SAFETY:` comments),
   logs a `form_submit` event, and renders the teaching-moment page.
4. The trainer logs in at `/trainer/login` with the demo admin password and
   views aggregate stats at `/trainer/dashboard`.

## Prerequisites

- Python 3.9+
- pip

## Setup / install

```bash
cd ~/projects/19-phishing-awareness-simulator
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Running it

```bash
# Option A
flask --app app run --port 5000

# Option B
python app.py
```

The app creates `instance/training_events.sqlite3` automatically on first
run (this directory is gitignored).

## Usage walkthrough

**As trainer — set up / check campaigns.** Two demo campaigns are seeded in
`app.py` (`DEFAULT_CAMPAIGNS`): `q4-finance-team` and `new-hire-onboarding`.
In a fuller build this list would be editable from the dashboard; here it is
defined in code to keep the demo self-contained.

**As a simulated trainee.**

```bash
curl -s http://127.0.0.1:5000/simulate/q4-finance-team | grep -i "TRAINING SIMULATION"
curl -s http://127.0.0.1:5000/simulate/q4-finance-team | grep -i "Northwind Example Corp"
```

Open `http://127.0.0.1:5000/simulate/q4-finance-team` in a browser, type
anything into the username/password fields, and click "Sign In." You will
immediately see the "You just fell for a simulated phishing page" teaching
screen.

**As trainer — view the dashboard.**

Visit `http://127.0.0.1:5000/trainer/login`, enter the demo password
(default `change-me-training-2026`, or whatever you set via the
`TRAINER_DEMO_PASSWORD` environment variable — **change this before any real
use**), and you will land on `/trainer/dashboard`, showing page-view counts,
submit counts, click-through rate, and the last event time per campaign.

## Project structure

```
19-phishing-awareness-simulator/
├── app.py
├── requirements.txt
├── templates/
│   ├── _banner.html
│   ├── fake_login.html
│   ├── teaching_moment.html
│   ├── trainer_login.html
│   └── dashboard.html
├── static/
│   └── style.css
├── README.md
├── SECURITY.md
├── LICENSE
└── .gitignore
```

## Security considerations

See `SECURITY.md` for the full write-up. In short: this is a demo, the admin
password is a hardcoded placeholder, there's no HTTPS/TLS termination built
in, and the Flask `SECRET_KEY` is a dev placeholder — all of which must be
hardened (or replaced with a real platform like GoPhish) before any use
beyond a local, authorized training exercise.

## License

MIT License — see `LICENSE`.
