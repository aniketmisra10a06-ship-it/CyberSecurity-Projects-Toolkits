# 11 · Email Phishing Awareness Simulation (Localhost Training Kit)

A **localhost-only**, fictitious-brand phishing-awareness exercise: generate
per-person "training notice" pages with a tracking link, click the link, and
immediately see a reveal page that explains it was a simulation and what red
flags were present — plus a simple results log of who clicked.

> This kit does **not** send real email, does **not** impersonate any real
> company or login page, and does **not** collect credentials. It's a
> link-click awareness exercise, not a full phishing-campaign platform. See
> `SECURITY.md` for the scope and why it's built this way.

## What this project is about

Organizations run authorized phishing simulations to measure and improve
staff awareness — sending realistic-but-fake "phishing" emails, then tracking
who clicks and showing them a teaching moment instead of a real
compromise. This project demonstrates the mechanics of that pattern in a
minimal, safe, fully local form:
- A **fictitious** notice template (brand: "Nimbus Cloud Suite" — made up, so
  this never impersonates a real company)
- A **tracking link** unique to each simulated recipient
- A **reveal/landing page** that immediately discloses the simulation and
  teaches the red flags
- A simple **results log** of who clicked and when

## How it works

1. `src/generate_links.py --recipients alice bob` fills
   `templates/fictitious_notice.html` with a per-recipient tracking link
   (`http://127.0.0.1:5050/training-click?r=<name>`) and writes one HTML file
   per recipient into `generated/`.
2. `src/server.py` runs a Flask app bound to `127.0.0.1:5050`. Visiting a
   tracking link logs the click (name + timestamp) to `data/clicks.json` and
   immediately shows a page that says, in large text, that this was a
   training simulation — along with the specific red flags that were present
   in the message.
3. `/results` shows the click log.

## Setup

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Usage

```bash
# 1. Start the local tracking/reveal server
python3 src/server.py

# 2. In another terminal, generate personalized training pages
python3 src/generate_links.py --recipients alice bob charlie

# 3. Open one of the generated pages (generated/alice.html) in a browser
#    and click the button, exactly as a real recipient would.

# 4. Check who has clicked so far
#    Visit http://127.0.0.1:5050/results
```

Because everything runs on `127.0.0.1`, this works as a personal learning
exercise (simulate yourself) or, with each "recipient" actually opening their
own generated page, a small supervised in-person/workshop exercise — not as
an unattended mass-email campaign.

## Project structure

```
11-phishing-awareness-simulation/
├── src/
│   ├── server.py
│   └── generate_links.py
├── templates/fictitious_notice.html
├── generated/        (created at runtime)
├── data/clicks.json  (created at runtime)
├── requirements.txt
├── README.md
├── SECURITY.md
├── LICENSE
├── CONTRIBUTING.md
├── CODE_OF_CONDUCT.md
└── .gitignore
```

## Scaling this up for a real organizational program

This kit intentionally stops short of being a full campaign platform (no
real email sending, no credential-harvesting page, no real-brand templates)
— that combination is exactly what makes a tool abusable for real phishing.
If you want to run an authorized program at organizational scale:
- Use an established, purpose-built platform (e.g.,
  [GoPhish](https://getgophish.com/)) under your security team's documented
  authorization and your organization's existing mail infrastructure
- Always get written sign-off from leadership/legal before sending any
  simulated phishing to real staff
- Never harvest real passwords, even in a simulation — ask for a 💡
  click/report action instead

## License
MIT — see `LICENSE`.
