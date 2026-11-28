# 27 - Burp Suite Basics Lab

A hands-on introduction to **Burp Suite**, the industry-standard intercepting
proxy used in nearly every professional web-application penetration test,
paired with a tiny local Flask app (`practice_app.py`) built specifically to
give beginners safe, legal, controlled targets for Burp's four most important
beginner tools: **Proxy**, **Repeater**, **Decoder**, and **Intruder**.

This project does **not** reimplement Burp Suite. Burp Suite is real,
well-known software by PortSwigger (Community Edition is free; Professional
is a commercial product with additional features such as the active
vulnerability scanner, more Intruder attack speed, and extensions via the
BApp Store). This lab only provides something *to use Burp Suite against*,
plus a guided walkthrough.

---

## Table of Contents

1. [What is Burp Suite, and why does it matter?](#what-is-burp-suite-and-why-does-it-matter)
2. [What this lab includes](#what-this-lab-includes)
3. [Architecture: how Burp fits between your browser and this app](#architecture-how-burp-fits-between-your-browser-and-this-app)
4. [Prerequisites](#prerequisites)
5. [Setup: installing and running the practice app](#setup-installing-and-running-the-practice-app)
6. [Configuring Burp Suite](#configuring-burp-suite)
7. [Installing Burp's CA certificate (HTTPS interception, general concept)](#installing-burps-ca-certificate-https-interception-general-concept)
8. [Guided Exercise 1: Proxy - Intercepting your first request](#guided-exercise-1-proxy---intercepting-your-first-request)
9. [Guided Exercise 2: Repeater - Tampering with the `role` parameter](#guided-exercise-2-repeater---tampering-with-the-role-parameter)
10. [Guided Exercise 3: Decoder - Decoding the base64 endpoint](#guided-exercise-3-decoder---decoding-the-base64-endpoint)
11. [Guided Exercise 4: Intruder - Brute-forcing the 4-digit PIN](#guided-exercise-4-intruder---brute-forcing-the-4-digit-pin)
12. [Project structure](#project-structure)
13. [Legal & Ethical Use](#legal--ethical-use)
14. [Security Considerations](#security-considerations)
15. [License](#license)

---

## What is Burp Suite, and why does it matter?

**Burp Suite** (by PortSwigger) is an intercepting HTTP(S) proxy and
toolkit that sits between your browser (or any HTTP client) and the web
application you're testing. Because nearly all modern attack surface for a
web app travels over HTTP(S), being able to see, pause, modify, and replay
every request and response your browser sends is the single most valuable
capability in web application security testing. That's exactly what Burp
provides, which is why it is the de-facto standard tool taught in
certifications (e.g. OSWE, eWPT), used in bug bounty programs, and relied on
by professional penetration testers worldwide.

Its core tools (all present in the free Community Edition):

- **Proxy** - intercepts and lets you inspect/modify live traffic between
  your browser and the target, request by request.
- **Repeater** - takes a single captured request and lets you edit and
  resend it repeatedly, comparing responses. This is where most manual
  "what if I change this parameter?" testing happens.
- **Decoder** - encodes/decodes/hashes data (Base64, URL encoding, HTML
  entities, hex, MD5/SHA, etc.) -- essential because web apps constantly
  encode data, and you need to read (and sometimes forge) it.
- **Intruder** - automates sending many variations of a request (e.g.
  trying every value in a wordlist or a numeric range against one
  parameter), useful for brute-forcing, fuzzing, and enumeration.
- **Target / Scope** - organizes what you've seen and lets you define what
  you're actually allowed/intending to test.

Burp Suite **Community Edition is free** and has every tool you need for
this lab. **Burp Suite Professional** (paid) adds the automated
vulnerability scanner, collaborator client for out-of-band testing, faster
Intruder throughput, saving/restoring full project state, and more
extensions -- none of which this beginner lab requires.

## What this lab includes

`practice_app.py` is a ~200-line Flask app with four practice surfaces,
each mapped to one Burp tool:

| Endpoint | Burp tool it's for | What it demonstrates |
|---|---|---|
| `POST /login` | **Proxy** (first intercept) | A plain login form with hardcoded demo credentials (`student` / `burpdemo123`) you can watch travel through Burp. |
| `POST /login` with a modified hidden `role` field | **Repeater** | A classic beginner parameter-tampering exercise: the form has a hidden `role=user` field; the server trusts it blindly. Change it to `role=admin` in Repeater and the response changes. |
| `GET /encode`, `GET /decode` | **Decoder** | Base64-encodes a value server-side so you can practice decoding it yourself in Burp's Decoder tab (and vice versa). |
| `POST /pin/check` | **Intruder** | A deliberately tiny, fully-enumerable 4-digit PIN (0000-9999 = 10,000 possibilities) to run a Sniper attack against. **This is a teaching keyspace, not a security claim about real PIN/OTP systems** -- see [Security Considerations](#security-considerations). |

## Architecture: how Burp fits between your browser and this app

```
 +-----------+        +-----------------------+        +--------------------+
 |  Browser  |  --->  |  Burp Suite (Proxy)   |  --->  |  practice_app.py   |
 | (or curl) |        |  listening 127.0.0.1  |        |  Flask, 127.0.0.1  |
 |           |  <---  |       :8080           |  <---  |       :5000        |
 +-----------+        +-----------------------+        +--------------------+
                               |
                               v
                     Proxy / Repeater / Decoder /
                     Intruder tabs inside Burp
```

- Your browser is configured to send all HTTP traffic to a local proxy at
  `127.0.0.1:8080` -- that proxy *is* Burp Suite.
- Burp forwards (or holds, for inspection) each request on to the real
  destination -- in this lab, `http://127.0.0.1:5000`, which is
  `practice_app.py`.
- Because everything here is `127.0.0.1` plain HTTP, there's no TLS to
  worry about for this specific lab. In a real-world engagement the target
  is almost always HTTPS, which is why installing Burp's CA certificate
  (see below) is a core general skill, even though it's optional for this
  particular exercise.

## Prerequisites

- **Python 3.8+** installed (`python3 --version`).
- **Burp Suite Community Edition** (free). Download from PortSwigger's
  official site: https://portswigger.net/burp/communitydownload
  - Available for Windows, macOS, and Linux.
  - Requires a Java runtime; PortSwigger's installer bundles one, so you
    normally don't need to install Java separately.
  - Community Edition has everything this lab needs (Proxy, Repeater,
    Decoder, Intruder -- note CE's Intruder is rate-limited compared to
    Pro, which is irrelevant here since our keyspace is tiny and local).
- A browser you don't mind temporarily pointing at a proxy (Firefox is a
  common choice because its proxy settings are independent of the OS; Burp
  also ships its own embedded Chromium browser that's pre-configured for
  you -- see below).
- Basic familiarity with `curl` is helpful for the "test it yourself"
  section but not required to follow the Burp walkthrough.

## Setup: installing and running the practice app

```bash
# 1. Move into the project directory
cd ~/projects/27-burpsuite-basics-lab

# 2. Create and activate a virtual environment
python3 -m venv venv
source venv/bin/activate        # On Windows: venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Run the practice app
python practice_app.py
```

You should see:

```
Burp Suite Basics practice app starting on http://127.0.0.1:5000
Configure your browser/Burp proxy to 127.0.0.1:8080 and browse via it.
```

Leave this running in its own terminal for the rest of the walkthrough.
Visit `http://127.0.0.1:5000/` directly in a browser first (without Burp)
just to confirm it works, then move on to configuring Burp.

## Configuring Burp Suite

1. **Launch Burp Suite Community Edition.** Choose "Temporary project" and
   "Use Burp defaults" to get started quickly.
2. Confirm Burp's proxy listener is active: go to **Proxy -> Proxy
   settings** (or the "Proxy" tab's settings sub-section depending on your
   version) and verify there's a listener on `127.0.0.1:8080`, running.
   This is Burp's default and usually needs no changes.
3. **Choose how your browser will route through Burp.** Two options:

   **Option A - Burp's built-in browser (easiest for beginners)**
   - In Burp, open the **Proxy** tab and click **Open Browser** (labelled
     "Intercept" / "Burp's browser" depending on version). This launches a
     pre-configured Chromium instance with the proxy settings and Burp's CA
     certificate already installed. Use this browser for the whole
     walkthrough and you can skip manual proxy/CA configuration entirely.

   **Option B - Configure your own browser's proxy manually**
   - Firefox: Settings -> General -> Network Settings -> Settings... ->
     "Manual proxy configuration" -> HTTP Proxy `127.0.0.1` Port `8080`,
     and check "Also use this proxy for HTTPS".
   - Chrome/Edge (uses OS proxy settings): set your OS-level HTTP/HTTPS
     proxy to `127.0.0.1:8080` (on Linux this is usually in your desktop
     environment's network settings, or you can use a proxy-switcher
     extension).
   - Confirm it worked: with the practice app running and your browser
     proxied through Burp, browse to `http://127.0.0.1:5000/` and watch a
     request show up in Burp's **Proxy -> HTTP history** tab.

4. **Turn "Intercept" on** in Burp's Proxy tab (**Proxy -> Intercept ->
   Intercept is on**) before doing Exercise 1 below, so you can see and hold
   a live request before it reaches the app.

## Installing Burp's CA certificate (HTTPS interception, general concept)

When Burp intercepts **HTTPS** traffic, it performs a controlled
man-in-the-middle: it presents your browser with a certificate signed by
Burp's own Certificate Authority (CA) instead of the real site's
certificate. For your browser to trust this without warnings, you install
Burp's CA certificate into your browser/OS trust store once.

General steps (useful for any future HTTPS target, not needed for this
specific lab):

1. With your browser proxied through Burp, visit `http://burp` (an internal
   address Burp recognizes) and download the CA certificate, **or** in
   Burp go to **Proxy -> Proxy settings -> Import / export CA certificate**
   and export it as a `.der` or `.pem` file.
2. Import it into your browser's/OS's certificate trust store as a trusted
   **Certificate Authority** (not just a trusted site certificate). Exact
   steps vary by browser/OS (Firefox: Settings -> Privacy & Security ->
   Certificates -> View Certificates -> Authorities -> Import; Windows:
   `certmgr.msc` -> Trusted Root Certification Authorities; macOS: Keychain
   Access -> System -> Certificates).
3. Restart the browser. HTTPS sites proxied through Burp will now show as
   trusted (no certificate warning), and Burp can decrypt/inspect/modify
   that traffic just like it does for plain HTTP.

> **Note for this lab specifically:** `practice_app.py` serves plain HTTP on
> `127.0.0.1:5000`. There is no TLS involved, so **CA certificate
> installation is optional and not required** to complete any exercise
> below. It's documented here because it's a core Burp Suite skill you'll
> need the moment you point Burp at any real (HTTPS) web application.

---

## Guided Exercise 1: Proxy - Intercepting your first request

**Goal:** see a raw HTTP request before it reaches the server, and forward
it along.

1. Make sure `practice_app.py` is running and your browser is proxied
   through Burp (see above). In Burp, go to **Proxy -> Intercept** and
   confirm **Intercept is on**.
2. In your browser, go to `http://127.0.0.1:5000/`.
3. Switch to Burp. You should see the raw `GET / HTTP/1.1` request sitting
   in the Intercept tab, headers and all.
4. Click **Forward** to let it continue to the server, then **Forward**
   again for any follow-up requests (e.g. for a favicon) until the page
   loads in your browser.
5. Check **Proxy -> HTTP history** and find the request/response pair for
   `/`. Click it and look at the **Response** panel -- you should see the
   raw HTML of the practice app's home page.

**Expected result:** you can see, pause, and release a single HTTP request
and inspect its exact bytes on the way in and the response on the way out.
This is the foundation every other Burp tool builds on.

## Guided Exercise 2: Repeater - Tampering with the `role` parameter

**Goal:** demonstrate a classic parameter-tampering / insecure
client-trust bug using the hidden `role` field on the login form.

1. With Intercept **on**, submit the login form in your browser (username
   `student`, password `burpdemo123`) by clicking "Log in".
2. In Burp's Intercept tab you'll see the raw `POST /login` request. Its
   body will look like:
   ```
   role=user&username=student&password=burpdemo123
   ```
3. Right-click the request and choose **Send to Repeater** (or press
   `Ctrl+R` / `Cmd+R`), then forward or drop the original in Intercept (your
   choice -- Repeater now has its own copy).
4. Switch to the **Repeater** tab. Click **Send** once as-is and look at the
   response -- note it says `"role": "user"`.
5. Now edit the request body, changing `role=user` to `role=admin`, and
   click **Send** again.
6. Compare the two responses side by side.

**Expected result:**

```json
// role=user  (ordinary response)
{"status": "success", "role": "user", "message": "Welcome, student! ..."}

// role=admin (after tampering)
{"status": "success", "role": "admin", "message": "Welcome, ADMIN student! ...",
 "secret_admin_panel": "/admin/super-secret-dashboard (demo only, not a real route)"}
```

**What this teaches:** the server never re-derived the user's role from its
own session/user database -- it trusted a value the client sent. This is a
simplified illustration of an **insecure direct trust / parameter
tampering** vulnerability class (related to "insecure direct object
reference" and broken access control, OWASP Top 10 category A01:2021 -
Broken Access Control). In a real application, role/permission data must
only ever be derived server-side (e.g. from an authenticated session
record), never accepted verbatim from client-controlled form fields,
cookies, or hidden inputs.

## Guided Exercise 3: Decoder - Decoding the base64 endpoint

**Goal:** practice using Burp's Decoder tool on data produced by the app.

1. In your browser (through Burp), visit:
   ```
   http://127.0.0.1:5000/encode?value=BurpSuiteIsFun
   ```
2. You'll get back JSON like:
   ```json
   {"input": "BurpSuiteIsFun", "base64": "QnVycFN1aXRlSXNGdW4=", "hint": "..."}
   ```
3. Copy the `base64` value (`QnVycFN1aXRlSXNGdW4=`).
4. In Burp, open the **Decoder** tab. Paste the value into the top text
   area.
5. Click **Decode as...** -> **Base64**. The decoded text should appear
   below, matching your original input (`BurpSuiteIsFun`).
6. Optional round-trip check: take that decoded plaintext, use Decoder's
   **Encode as... -> Base64** to re-encode it, and confirm you get the same
   base64 string back. You can also verify server-side via:
   ```
   http://127.0.0.1:5000/decode?value=QnVycFN1aXRlSXNGdW4=
   ```

**Expected result:** Burp's Decoder output matches the app's own `/decode`
output, confirming you've correctly used the tool, and reinforcing that
Base64 is an *encoding* (freely reversible, not encryption) -- data you'll
constantly run into inside cookies, tokens, and request bodies during real
testing.

## Guided Exercise 4: Intruder - Brute-forcing the 4-digit PIN

**Goal:** use Burp Intruder's Sniper attack to try all 10,000 possible
4-digit PINs against `/pin/check` and find the one that succeeds.

1. First, generate a request to use as a template. With Intercept on,
   submit any PIN guess, e.g. using curl in another terminal (or a simple
   HTML form/fetch from the browser) so it passes through Burp:
   ```bash
   curl -x http://127.0.0.1:8080 -s -X POST http://127.0.0.1:5000/pin/check \
        -d "pin=0000"
   ```
   (`-x http://127.0.0.1:8080` routes curl itself through Burp's proxy so
   the request appears in Burp, the same way your browser's requests do.)
2. In Burp's **Proxy -> HTTP history**, find that `POST /pin/check`
   request, right-click it, and choose **Send to Intruder**.
3. Switch to the **Intruder** tab:
   - **Positions** sub-tab: Burp auto-highlights parameters as payload
     positions. Clear all highlights, then manually select just the `0000`
     value in the body (`pin=0000`) and click **Add §** so it's wrapped as
     `pin=§0000§`. Attack type: **Sniper** (single position, one payload set
     -- the right choice when brute-forcing one parameter).
   - **Payloads** sub-tab: set **Payload type** to **Numbers**. Configure:
     - From: `0`, To: `9999`, Step: `1`
     - Min integer digits: `4`, Max integer digits: `4` (so Burp zero-pads,
       e.g. sends `0007` not `7`) -- matches how `practice_app.py` expects
       a 4-digit string, though the app also accepts shorter numeric
       strings and zero-pads them itself as a convenience.
   - (Optional) **Options/Settings** sub-tab: under "Grep - Match", add the
     string `success` so Burp adds a column flagging which response(s)
     contain it, making the correct guess trivial to spot in a results
     table of 10,000 rows.
4. Click **Start attack** (Community Edition's Intruder is rate-limited
   compared to Pro, so expect this to take noticeably longer than it would
   on Pro -- for a local app and 10,000 requests this is still very
   quick, typically well under a few minutes).
5. When it finishes, sort/filter the results table by the **Status** code
   column (the correct PIN returns **HTTP 200**; every wrong guess returns
   **HTTP 403**) or by your Grep-Match "success" column, or by response
   **Length** (the success response body is a different length than the
   denial response).

**Expected result:** exactly one request out of 10,000 -- the one sending
`pin=4217` -- returns HTTP 200 with `{"status": "success", ...}`; all
others return HTTP 403 with `{"status": "denied", ...}`. This demonstrates
Intruder's **Sniper** attack type (one payload position, one payload set,
each payload tried in turn) and the general brute-force workflow: define
positions, choose a payload set, run, then spot the outlier in the results
table by status/length/grep-match.

> This exercise works because the keyspace is deliberately tiny (4 digits,
> no rate limiting). See [Security Considerations](#security-considerations)
> for why real-world systems must not work this way.

---

## Project structure

```
27-burpsuite-basics-lab/
├── practice_app.py     # Flask practice target (login, role-tampering, decoder, PIN)
├── requirements.txt    # Python dependencies (Flask)
├── README.md           # This walkthrough
├── SECURITY.md         # Responsible-use notes, scope, reporting placeholder
├── LICENSE             # MIT License
└── .gitignore          # Python/venv ignores
```

## Legal & Ethical Use

- **Only test what you're authorized to test.** This lab's practice app
  exists so you have a legal, local target for every exercise above. Burp
  Suite is a legitimate, dual-use professional security tool -- the exact
  same Proxy/Repeater/Intruder techniques taught here can be pointed at
  real websites, and doing so without the owner's explicit, documented
  authorization is illegal in most jurisdictions (e.g. unauthorized access
  laws such as the US Computer Fraud and Abuse Act, UK Computer Misuse Act,
  and equivalents elsewhere), regardless of intent.
- **Never run Intruder-style brute forcing, parameter tampering, or any
  other technique from this lab against systems you do not own or do not
  have a signed engagement/bug-bounty scope for.**
- **Keep `practice_app.py` bound to localhost.** It has no authentication
  hardening, rate limiting, or lockout by design -- that's what makes it a
  safe teaching target *only as long as it stays local*. See SECURITY.md.
- If you want to practice against intentionally-vulnerable applications
  beyond this lab, use other well-known, purpose-built, legal targets such
  as OWASP Juice Shop, DVWA, WebGoat, or PortSwigger's own free Web
  Security Academy labs (https://portswigger.net/web-security) -- all
  designed for exactly this kind of authorized practice.

## Security Considerations

This lab intentionally contains two vulnerability classes to teach
specific lessons. Do not carry either pattern into real code:

1. **Client-trusted `role` parameter (insecure trust boundary /
   parameter tampering).** The `/login` endpoint reads `role` straight
   from the submitted form body and uses it to decide the response,
   instead of deriving the user's role from server-side session/user
   state. This is a simplified illustration of **broken access control**
   (OWASP Top 10 A01:2021) and the general class of bugs sometimes
   described as "insecure direct object/parameter trust" -- anywhere a
   server makes an authorization decision based on a value the client
   could simply edit. **Defense:** always derive permissions/roles from
   authenticated, server-side state (session, database lookup signed by
   the server), and treat every client-supplied field -- visible or
   hidden -- as untrusted input.

2. **Brute-forceable 4-digit PIN with no rate limiting or lockout.** The
   `/pin/check` endpoint accepts unlimited attempts with no delay,
   lockout, or alerting, which is precisely why it's small enough (10,000
   possibilities) to brute-force with Intruder in a lab setting in under a
   few minutes. **This is not a claim about how real-world PIN/OTP systems
   are built or should be attacked** -- it is a safe, bounded teaching
   keyspace. **Defense in real systems:** rate limit authentication
   attempts per account/IP, add exponential backoff or account lockout
   after a handful of failures, require multi-factor authentication
   alongside any PIN/OTP, use constant-time comparison to avoid timing
   side-channels, and log/alert on repeated failures. A real PIN of only 4
   digits should never be reachable without these controls layered on top.

## License

Released under the [MIT License](LICENSE) - see the LICENSE file for the
full text.
