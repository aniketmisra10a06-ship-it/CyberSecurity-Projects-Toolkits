# 21 - Custom Wordlist Generator

A beginner-friendly, pure-Python command-line tool that generates **targeted,
personalized password wordlists** from personal-info "seed" words, for use in
**authorized** password-strength audits and penetration tests. This is
project #21 in a beginner ethical-hacking curriculum.

It is conceptually similar to well-known open-source tools like
[CUPP](https://github.com/Mebus/cupp) ("Common User Passwords Profiler") and
[crunch](https://sourceforge.net/projects/crunch-wordlist/): it does not
attack anything by itself. It produces a `.txt` list of candidate password
strings that you then use with a separate, authorized password-auditing
process (e.g. checking them against your own password manager's entries,
or feeding them to a hash-cracking tool like `hashcat`/`john` against
credentials you own or are explicitly authorized to test).

---

## Why wordlists matter in password auditing

Generic wordlists (like `rockyou.txt`) contain millions of the *most common*
passwords ever leaked in breaches. They're useful for catching people who use
truly generic passwords ("password123", "qwerty", etc.), but real people
rarely pick passwords completely at random -- they pick passwords based on
things that are meaningful and memorable to *them*: their name, a pet's name,
a birth year, a favorite number, their company name, combined with the kinds
of tweaks humans naturally make (capitalizing the first letter, swapping a
few letters for numbers, tacking "123" or "!" on the end, etc.).

A **custom/targeted wordlist** built from a specific person's (or
organization's) real-world context is dramatically more effective at
catching *that* person's weak or predictable password than a generic list,
because it models the actual mental shortcuts people take: `Spot1990!`,
`j0hnsmith`, `MyCompany2024`, and so on. This is exactly why professional
penetration testers build OSINT profiles on an authorized target and feed
that information into a tool like this one before attempting a
password-strength assessment or credential-stuffing-resistance test.

The flip side (see "Legal & Ethical Use" below) is that this same technique
is exactly what a malicious attacker would use against a target without
permission -- which is why this tool, and techniques like it, must only be
used with proper authorization.

---

## Features

- **Flexible seed input**: provide personal-info seed words via CLI flags
  (`--name`, `--nickname`, `--pet`, `--company`, `--year`, `--number`,
  `--word`) and/or an interactive prompt mode (`--interactive`).
- **Rule-based mutation engine** (pure Python standard library, no
  third-party dependencies):
  - Case variations: `lower`, `UPPER`, `Capitalized`, `tOGGLEcase`
  - Leetspeak substitutions: `a->4`, `e->3`, `i->1`, `o->0`, `s->5`
    (both single-letter and "fully leeted" variants)
  - Common suffixes: years you supply, `!`, `123`, `@`, `#`, `$`, and every
    number `0`-`99` (configurable via `--max-suffix-num`)
  - Common prefixes: `the`, `my`, `im`, `iam`
  - **Concatenations** of pairs of seed words in both orders (e.g.
    `name` + `year` -> `john1990` and `1990john`), since name+year and
    pet+company style combos are extremely common real passwords
- **Min/max length filters** (`--min-len` / `--max-len`) to keep output
  realistic for typical password policies.
- **Merge & de-duplicate** with an existing wordlist file (`--merge`),
  preserving order and removing duplicates.
- **Size safety controls**, since combinatorial mutation can explode very
  quickly:
  - Prints a `[*] Total unique candidates generated` count and a `[!]`
    warning whenever the raw generated count exceeds your limit.
  - Applies a **default cap of 200,000 words** if you don't pass `--limit`.
  - Enforces a **hard ceiling of 2,000,000 words** no matter what.
  - `--count` prints a final numeric summary (also always shown on
    stderr regardless of the flag).
- **No external dependencies** - just Python 3's standard library
  (`argparse`, `itertools`, `os`, `sys`, `datetime`), so it's easy for
  beginners to read, modify, and extend.

---

## How it works (mutation engine explanation)

1. **Collect seed words.** Every piece of personal info you provide (name,
   nickname, pet, company, numbers, free-form words) becomes a "seed word."
   Years are tracked separately since they're used as suffixes, not as
   standalone words.
2. **Mutate each seed word** through a chain of rule functions
   (`mutate_word()` in `wordlist_gen.py`):
   - `case_variants()` -> adds `lower/UPPER/Capitalized/tOGGLEcase` forms
   - `leetspeak_variants()` -> swaps letters for look-alike digits
   - `apply_suffixes()` -> appends common suffixes/years/`0`-`99`
   - `apply_prefixes()` -> prepends common prefixes
   Each step runs on the *growing* pool from the previous step, so you get
   combinations like `Spot` -> `sp0t` -> `sp0t1990` -> `iamsp0t1990`.
3. **Concatenate seed word pairs** (`generate_concatenations()`) in both
   orders, then mutate those combined strings the same way (minus prefixes,
   to keep growth manageable).
4. **De-duplicate** everything while preserving first-seen order, and drop
   any word outside your `--min-len`/`--max-len` range.
5. **Optionally merge** with an existing wordlist file, de-duplicating
   again.
6. **Optionally truncate** to your `--limit` (or the default/hard-ceiling
   safety caps described above), then write the final list to your output
   `.txt` file, one word per line.

Because each stage is a small, separate, pure-Python function, it's easy to
read, test, disable (`--no-leet`, `--no-case`, etc.), or extend with your
own rule (e.g. add a new suffix list, or a new leetspeak mapping) -- that's
the "rule-based mutation engine" design.

---

## Prerequisites

- **Python 3.7+** only. No third-party packages are required (see
  `requirements.txt`).

## Setup

```bash
cd ~/projects/21-custom-wordlist-generator
# (optional) create a virtual environment - not required since there are
# no dependencies, but it's good practice:
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt   # no-op: file is intentionally empty
```

## Usage examples

View full help:

```bash
python3 wordlist_gen.py --help
```

Generate a wordlist from CLI args, capped at 5,000 words:

```bash
python3 wordlist_gen.py --name johnsmith --year 1990 --pet rex \
    -o wordlist.txt --limit 5000 --count
```

Use interactive mode (you'll be prompted for each field):

```bash
python3 wordlist_gen.py --interactive -o my_wordlist.txt
```

Merge newly generated words into an existing wordlist, de-duplicating:

```bash
python3 wordlist_gen.py --name alice --year 1985 --merge old_list.txt -o combined.txt
```

Narrow the mutation space (smaller, more targeted list) by disabling some
rules and tightening length filters:

```bash
python3 wordlist_gen.py --name testuser --pet spot --no-prefixes --no-concat \
    --min-len 6 --max-len 14 --limit 2000 -o tight_list.txt
```

### Sample output snippet

Running:

```bash
python3 wordlist_gen.py --name testuser --year 1990 --pet spot --limit 150 \
    -o examples/example_output.txt --count
```

produces console output like:

```
[*] Seed words: ['testuser', 'spot']
[*] Years: ['1990']
[*] Total unique candidates generated (before limit/merge): 8140
[!] WARNING: Generated 8140 candidates, which exceeds the limit of 150.
    Truncating output to the first 150 words. Use --limit to adjust...
[+] Wrote 150 words to 'examples/example_output.txt' (generated at ...)
150
[i] Reminder: only use this wordlist against accounts/systems you own or
    are explicitly authorized to test. See README.md -> 'Legal & Ethical Use'.
```

...and a `wordlist.txt` containing lines such as:

```
testuser
TESTUSER
Testuser
t3stus3r
te5tu5er
testuser123
testuser1990
iamtestuser99
thet3stus3r1990
spot
sp0t
Spot1990
testuserspot
spottestuser1990
```

A small, pre-generated example file (built from the obviously fake seed
data `testuser` / `1990` / `spot`) is checked into
[`examples/example_output.txt`](examples/example_output.txt) so you can see
real output without running the tool yourself.

---

## Project structure

```
21-custom-wordlist-generator/
├── wordlist_gen.py          # Main CLI tool (mutation engine + CLI + interactive mode)
├── README.md                 # This file
├── SECURITY.md                # Vulnerability reporting & responsible-use notes
├── LICENSE                    # MIT License
├── requirements.txt           # No external deps - stdlib only
├── .gitignore                 # Ignores generated *.txt wordlists (keeps examples/)
└── examples/
    └── example_output.txt     # Sample output generated from fake seed data
```

---

## Legal & Ethical Use

**This tool must only be used to generate wordlists about yourself, or about
a person/organization that has given you clear, documented authorization to
test their account or system security** (for example, as part of a signed
penetration-testing engagement, a bug-bounty program's defined scope, or your
own personal password-strength self-audit).

- Do **not** use this tool, or the wordlists it produces, against any
  account or system you do not own and are not explicitly authorized to
  test.
- Using a password wordlist to attempt to access accounts or systems
  without authorization is **unauthorized computer access**, and is illegal
  in most jurisdictions -- for example, under the U.S. **Computer Fraud and
  Abuse Act (CFAA)**, the UK **Computer Misuse Act**, and equivalent
  computer-misuse laws in other countries. Violations can carry serious
  civil and criminal penalties.
- "Authorization" means a clear, documented agreement (e.g. a signed
  penetration-test scope-of-work, a bug bounty program's published rules,
  or your own ownership of the account/system) -- not an assumption, not a
  verbal "sure, go ahead," and never testing a third party's personal
  account "as a favor" or "just to check."
- This project exists purely for **learning how password-auditing tools
  work** and for **authorized defensive use** (e.g. checking whether your
  own passwords, or your organization's passwords with permission, would
  fall to a targeted guessing attack). Treat it the same way you would
  treat `cupp`, `crunch`, `hashcat`, or any other dual-use security tool.

See also `SECURITY.md` for the responsible-use and dual-use-software notes.

---

## Security Considerations

Generated wordlists are, by design, full of personal information (real
names, nicknames, pet names, birth years, company names, and predictable
mutations of all of the above). Treat any wordlist file you generate from
real data as sensitive personal data:

- **Don't commit generated wordlists to version control.** This project's
  `.gitignore` already ignores every generated `*.txt` file except the
  fake-data example in `examples/`. Keep it that way in your own forks/use.
- **Don't upload generated wordlists to public locations** (pastebins,
  public cloud storage, chat tools without access control, etc).
- **Store them only as long as you need them.** Once you've finished the
  authorized password audit, delete the wordlist file(s).
- **Delete securely when you're done.** A normal `rm`/delete just removes
  the filesystem pointer on most systems; the data can sometimes still be
  recovered from disk. For sensitive wordlists, consider a secure-delete
  utility (e.g. `shred -u wordlist.txt` on Linux, or full-disk encryption
  so that deleted blocks are cryptographically inaccessible) rather than a
  plain delete, especially on traditional spinning-disk storage.
- **Limit who can read the file** while it exists (restrictive file
  permissions, e.g. `chmod 600 wordlist.txt`) since it may double as a
  partial profile of someone's personal information.

---

## License

This project is licensed under the MIT License - see [`LICENSE`](LICENSE)
for details.
