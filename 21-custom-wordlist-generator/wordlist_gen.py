#!/usr/bin/env python3
"""
wordlist_gen.py - Custom Wordlist Generator for Authorized Password-Strength Testing
=======================================================================================

PURPOSE
-------
Generates targeted password wordlists from personal-info "seed" words (name,
nickname, birth year, pet name, company name, favorite numbers, etc.) so that
YOU can audit the strength of YOUR OWN passwords, or passwords belonging to a
system/account you are explicitly authorized to test (e.g. as part of a signed
penetration-testing engagement or an internal security awareness exercise).

This tool is educational and is modeled on the same idea as well-known
open-source tools like CUPP ("Common User Passwords Profiler") and crunch:
it does NOT attack anything itself. It only produces a list of candidate
strings for later use with an authorized password-auditing tool (for example
to check against a list of your own hashed passwords, or to feed into a
tool like `hashcat`/`john` against credentials you own/are authorized to test).

LEGAL & ETHICAL USE - READ THIS
--------------------------------
Only generate wordlists about yourself, or about a person/organization that
has given you clear, documented authorization to test their accounts or
systems. Using a wordlist like this against accounts or systems you do not
own and are not authorized to test is illegal in most jurisdictions (for
example, under the U.S. Computer Fraud and Abuse Act (CFAA) and similar
computer-misuse laws elsewhere) and is unethical. See README.md and
SECURITY.md for more detail.

HOW IT WORKS (mutation engine, pure Python stdlib, no external deps)
----------------------------------------------------------------------
1. Collect "seed words" (raw personal-info tokens) from CLI args or an
   interactive prompt.
2. Apply a chain of mutation "rules" to every seed word (and to
   concatenations of pairs of seed words):
     - case variations (lower, UPPER, Capitalized, tOGGLE)
     - leetspeak substitutions (a->4, e->3, i->1, o->0, s->5)
     - common prefixes (e.g. "the", "my")
     - common suffixes (years, "!", "123", 0-99)
3. De-duplicate everything (order-preserving) and apply min/max length
   filters.
4. Optionally merge with an existing wordlist file (also de-duplicated).
5. Optionally cap the total output with --limit (because the combinatorial
   explosion of all these mutations/suffixes/prefixes/concatenations can
   get very large very fast -- the tool warns you about this).
6. Write the final wordlist to a .txt file and print a summary of how many
   words were generated/kept.

Run `python3 wordlist_gen.py --help` for full usage, or
`python3 wordlist_gen.py --interactive` to be prompted for seed words.
"""

import argparse
import itertools
import os
import sys
from datetime import datetime

# ---------------------------------------------------------------------------
# Constants / configuration
# ---------------------------------------------------------------------------

# Leetspeak substitution table: character -> list of replacement characters
# (a word can be mutated with each substitution applied independently, and
#  also with all of them applied together -- see leetspeak_variants()).
LEET_MAP = {
    "a": "4",
    "e": "3",
    "i": "1",
    "o": "0",
    "s": "5",
}

# Common suffixes people tack onto passwords. Numeric 0-99 suffixes are
# generated separately (see numeric_suffixes()) to avoid typing them all out.
COMMON_SUFFIXES = ["!", "123", "1", "12", "321", "007", "99", "01", "@", "#", "$"]

# Common prefixes people put in front of passwords.
COMMON_PREFIXES = ["the", "my", "im", "iam"]

# A hard ceiling on how many words we will ever hold in memory / write out,
# regardless of --limit, just as a last-resort safety valve against typos
# like --limit 500000000 blowing up someone's RAM/disk.
HARD_CEILING = 2_000_000

# Default cap used when the user does not pass --limit at all, so that a
# beginner cannot accidentally generate tens of millions of lines by default.
DEFAULT_LIMIT_IF_UNSET = 200_000


# ---------------------------------------------------------------------------
# Mutation engine
# ---------------------------------------------------------------------------

def case_variants(word):
    """Return a set of common case variations of a word."""
    variants = set()
    if not word:
        return variants
    variants.add(word)
    variants.add(word.lower())
    variants.add(word.upper())
    variants.add(word.capitalize())
    # tOGGLE case: flip the case of every character
    toggled = "".join(c.lower() if c.isupper() else c.upper() for c in word)
    variants.add(toggled)
    return variants


def leetspeak_variants(word):
    """
    Return a set of leetspeak substitutions of `word`.

    Produces:
      - the single-character substitutions (one letter swapped at a time)
      - the "fully leeted" version (every eligible letter swapped at once)
    This keeps the combinatorial growth manageable while still covering the
    most common leetspeak patterns people actually use in passwords.
    """
    variants = set()
    lower = word.lower()

    # Fully-leeted version (preserves original case pattern as best we can
    # by just leeting the lowercase form -- simplest & most predictable).
    full = "".join(LEET_MAP.get(ch, ch) for ch in lower)
    variants.add(full)

    # Single-substitution versions: swap only one occurrence-type of letter
    # at a time, leaving the rest alone (e.g. "password" -> "p4ssword").
    for letter, digit in LEET_MAP.items():
        if letter in lower:
            variants.add(lower.replace(letter, digit))

    return variants


def numeric_suffixes(max_num=99):
    """Return suffix strings '0' through str(max_num), e.g. ['0','1',...,'99']."""
    return [str(n) for n in range(0, max_num + 1)]


def apply_suffixes(word, suffixes):
    return {word + s for s in suffixes}


def apply_prefixes(word, prefixes):
    return {p + word for p in prefixes}


def generate_concatenations(seed_words, max_pairs=True):
    """
    Concatenate pairs of distinct seed words in both orders
    (e.g. "john" + "1990" -> "john1990" and "1990john").
    This models common patterns like name+birthyear or pet+company.
    """
    combos = set()
    cleaned = [w for w in seed_words if w]
    for a, b in itertools.permutations(cleaned, 2):
        combos.add(a + b)
    return combos


def mutate_word(word, years=None, use_leet=True, use_case=True,
                 use_suffixes=True, use_prefixes=True, max_suffix_num=99):
    """
    Run the full mutation chain on a single seed word and return a set of
    generated candidate strings (including the original word itself).
    """
    years = years or []
    pool = {word}

    # Step 1: case variations
    if use_case:
        case_pool = set()
        for w in pool:
            case_pool |= case_variants(w)
        pool |= case_pool

    # Step 2: leetspeak (applied on top of the case variants we have so far,
    # but leetspeak_variants() normalizes to lowercase internally, which is
    # the realistic way people actually type leetspeak passwords).
    if use_leet:
        leet_pool = set()
        for w in pool:
            leet_pool |= leetspeak_variants(w)
        pool |= leet_pool

    # Step 3: suffixes (years + common suffixes + numeric 0-99)
    if use_suffixes:
        suffix_list = list(COMMON_SUFFIXES)
        suffix_list += [str(y) for y in years]
        suffix_list += numeric_suffixes(max_suffix_num)
        suffix_pool = set()
        base_words = list(pool)  # snapshot so we don't suffix our own suffixes
        for w in base_words:
            suffix_pool |= apply_suffixes(w, suffix_list)
        pool |= suffix_pool

    # Step 4: prefixes (applied to the base words only, to limit explosion)
    if use_prefixes:
        prefix_pool = set()
        base_words = list(pool)
        for w in base_words:
            prefix_pool |= apply_prefixes(w, COMMON_PREFIXES)
        pool |= prefix_pool

    return pool


def build_wordlist(seed_words, years=None, use_leet=True, use_case=True,
                    use_suffixes=True, use_prefixes=True, use_concat=True,
                    min_len=4, max_len=20, max_suffix_num=99):
    """
    Build the full de-duplicated, order-preserving wordlist from all seed
    words (individually mutated) plus concatenations of seed word pairs
    (also mutated with suffixes, since name+year+suffix is an extremely
    common real-world password pattern).

    Returns a list (insertion-ordered) of candidate words that pass the
    min_len/max_len filters.
    """
    seen = set()
    ordered = []

    def add(w):
        if w and w not in seen:
            if min_len <= len(w) <= max_len:
                seen.add(w)
                ordered.append(w)
            else:
                # still mark as seen so we don't re-check it, but don't output it
                seen.add(w)

    # Individual seed words, fully mutated
    for word in seed_words:
        for variant in mutate_word(
            word, years=years, use_leet=use_leet, use_case=use_case,
            use_suffixes=use_suffixes, use_prefixes=use_prefixes,
            max_suffix_num=max_suffix_num,
        ):
            add(variant)

    # Concatenations of pairs of seed words (e.g. name+petname, name+year)
    if use_concat and len(seed_words) > 1:
        for combo in generate_concatenations(seed_words):
            # Mutate the concatenation too, but skip prefixes here to keep
            # the growth rate sane (concatenations are already longer).
            for variant in mutate_word(
                combo, years=years, use_leet=use_leet, use_case=use_case,
                use_suffixes=use_suffixes, use_prefixes=False,
                max_suffix_num=max_suffix_num,
            ):
                add(variant)

    return ordered


# ---------------------------------------------------------------------------
# Merging with an existing wordlist
# ---------------------------------------------------------------------------

def merge_with_existing(new_words, existing_path):
    """
    Merge newly generated words with an existing wordlist file,
    de-duplicating while preserving order (existing file's words first,
    then new words that aren't already present).
    """
    merged = []
    seen = set()

    if existing_path and os.path.isfile(existing_path):
        with open(existing_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                w = line.rstrip("\n\r")
                if w and w not in seen:
                    seen.add(w)
                    merged.append(w)

    for w in new_words:
        if w not in seen:
            seen.add(w)
            merged.append(w)

    return merged


# ---------------------------------------------------------------------------
# Interactive mode
# ---------------------------------------------------------------------------

def interactive_collect():
    """Prompt the user interactively for seed words. Returns a dict of lists."""
    print("=" * 70)
    print("Custom Wordlist Generator - Interactive Mode")
    print("=" * 70)
    print("Only enter information about YOURSELF or a client who has given")
    print("you written authorization to test their password security.")
    print("Leave a field blank and press Enter to skip it.\n")

    def ask(prompt_text):
        val = input(prompt_text).strip()
        return val

    def ask_list(prompt_text):
        raw = ask(prompt_text)
        if not raw:
            return []
        return [item.strip() for item in raw.split(",") if item.strip()]

    seeds = {}
    seeds["name"] = ask("Full name or username (e.g. johnsmith): ")
    seeds["nickname"] = ask("Nickname: ")
    seeds["pet"] = ask("Pet name: ")
    seeds["company"] = ask("Company / organization name: ")
    seeds["years"] = ask_list("Birth year(s) / important year(s), comma-separated (e.g. 1990,2015): ")
    seeds["numbers"] = ask_list("Favorite number(s), comma-separated (e.g. 7,23): ")
    seeds["extra"] = ask_list("Any other words (hobbies, city, etc.), comma-separated: ")

    return seeds


def flatten_interactive_seeds(seeds):
    """Turn the interactive_collect() dict into a flat list of seed words + a list of years."""
    words = []
    for key in ("name", "nickname", "pet", "company"):
        if seeds.get(key):
            words.append(seeds[key])
    words.extend(seeds.get("numbers", []))
    words.extend(seeds.get("extra", []))
    years = seeds.get("years", [])
    return words, years


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_arg_parser():
    parser = argparse.ArgumentParser(
        prog="wordlist_gen.py",
        description=(
            "Generate a custom password wordlist from personal-info seed words, "
            "for authorized password-strength auditing / pentesting ONLY. "
            "See README.md for legal & ethical use guidelines."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python3 wordlist_gen.py --name johnsmith --year 1990 --pet rex "
            "-o wordlist.txt --limit 5000\n"
            "  python3 wordlist_gen.py --interactive -o my_wordlist.txt\n"
            "  python3 wordlist_gen.py --name alice --merge old_list.txt -o combined.txt\n"
        ),
    )

    seed_group = parser.add_argument_group("seed inputs (personal info)")
    seed_group.add_argument("--name", action="append", default=[],
                             help="Name or username seed word. Can be repeated.")
    seed_group.add_argument("--nickname", action="append", default=[],
                             help="Nickname seed word. Can be repeated.")
    seed_group.add_argument("--pet", action="append", default=[],
                             help="Pet name seed word. Can be repeated.")
    seed_group.add_argument("--company", action="append", default=[],
                             help="Company/organization name seed word. Can be repeated.")
    seed_group.add_argument("--year", action="append", default=[],
                             help="Birth year or other important year (e.g. 1990). Can be repeated.")
    seed_group.add_argument("--number", action="append", default=[],
                             help="Favorite number or other significant number. Can be repeated.")
    seed_group.add_argument("--word", action="append", default=[],
                             help="Any other free-form seed word (hobby, city, etc). Can be repeated.")

    mode_group = parser.add_argument_group("mode")
    mode_group.add_argument("--interactive", action="store_true",
                             help="Prompt interactively for seed words instead of (or in addition to) CLI args.")

    mut_group = parser.add_argument_group("mutation options")
    mut_group.add_argument("--no-leet", action="store_true", help="Disable leetspeak substitutions.")
    mut_group.add_argument("--no-case", action="store_true", help="Disable case variations.")
    mut_group.add_argument("--no-suffixes", action="store_true", help="Disable suffixes (years/numbers/symbols).")
    mut_group.add_argument("--no-prefixes", action="store_true", help="Disable prefixes (the/my/im/iam).")
    mut_group.add_argument("--no-concat", action="store_true", help="Disable concatenation of seed word pairs.")
    mut_group.add_argument("--max-suffix-num", type=int, default=99,
                            help="Highest numeric suffix to append, e.g. 99 means suffixes 0-99 (default: 99).")

    filt_group = parser.add_argument_group("filters & limits")
    filt_group.add_argument("--min-len", type=int, default=4, help="Minimum word length to keep (default: 4).")
    filt_group.add_argument("--max-len", type=int, default=20, help="Maximum word length to keep (default: 20).")
    filt_group.add_argument("--limit", type=int, default=None,
                             help=("Maximum number of words to write to output. Mutation/permutation "
                                   "counts can explode combinatorially with more seed words/options, "
                                   f"so a default cap of {DEFAULT_LIMIT_IF_UNSET:,} is applied if you "
                                   "don't pass --limit explicitly. Pass --limit 0 to disable the cap "
                                   f"(hard ceiling: {HARD_CEILING:,})."))

    io_group = parser.add_argument_group("input/output")
    io_group.add_argument("-o", "--output", default="wordlist.txt",
                           help="Output wordlist file path (default: wordlist.txt).")
    io_group.add_argument("--merge", default=None,
                           help="Existing wordlist file to merge/de-duplicate with the generated words.")
    io_group.add_argument("--count", action="store_true",
                           help="Print a count summary after generation (also always printed to stderr).")

    return parser


def collect_seed_words(args):
    """Combine CLI-arg seeds and (if requested) interactive seeds into one list + years list."""
    words = []
    years = []

    words.extend(args.name)
    words.extend(args.nickname)
    words.extend(args.pet)
    words.extend(args.company)
    words.extend(args.number)
    words.extend(args.word)
    years.extend(args.year)

    if args.interactive:
        seeds = interactive_collect()
        extra_words, extra_years = flatten_interactive_seeds(seeds)
        words.extend(extra_words)
        years.extend(extra_years)

    # Clean: strip whitespace, drop empties, keep order, drop dup seed words
    cleaned = []
    seen = set()
    for w in words:
        w = w.strip()
        if w and w not in seen:
            seen.add(w)
            cleaned.append(w)

    clean_years = []
    for y in years:
        y = str(y).strip()
        if y and y not in clean_years:
            clean_years.append(y)

    return cleaned, clean_years


def main():
    parser = build_arg_parser()
    args = parser.parse_args()

    seed_words, years = collect_seed_words(args)

    if not seed_words:
        parser.error(
            "No seed words provided. Use --name/--nickname/--pet/--company/--year/"
            "--number/--word, and/or --interactive. Run with --help for examples."
        )

    print(f"[*] Seed words: {seed_words}", file=sys.stderr)
    if years:
        print(f"[*] Years: {years}", file=sys.stderr)

    # Determine effective limit
    if args.limit is None:
        effective_limit = DEFAULT_LIMIT_IF_UNSET
        limit_was_default = True
    elif args.limit == 0:
        effective_limit = HARD_CEILING
        limit_was_default = False
    else:
        effective_limit = min(args.limit, HARD_CEILING)
        limit_was_default = False

    if limit_was_default:
        print(
            f"[!] WARNING: No --limit given. Mutation/permutation counts can explode "
            f"combinatorially with more seed words and options enabled. Applying a "
            f"default safety cap of {DEFAULT_LIMIT_IF_UNSET:,} words. Pass --limit N "
            f"to set your own cap, or --limit 0 to raise it to the hard ceiling of "
            f"{HARD_CEILING:,}.",
            file=sys.stderr,
        )

    words = build_wordlist(
        seed_words,
        years=years,
        use_leet=not args.no_leet,
        use_case=not args.no_case,
        use_suffixes=not args.no_suffixes,
        use_prefixes=not args.no_prefixes,
        use_concat=not args.no_concat,
        min_len=args.min_len,
        max_len=args.max_len,
        max_suffix_num=args.max_suffix_num,
    )

    total_generated = len(words)
    print(f"[*] Total unique candidates generated (before limit/merge): {total_generated:,}", file=sys.stderr)

    if total_generated > effective_limit:
        print(
            f"[!] WARNING: Generated {total_generated:,} candidates, which exceeds the "
            f"limit of {effective_limit:,}. Truncating output to the first "
            f"{effective_limit:,} words. Use --limit to adjust, or reduce the number "
            f"of seed words / mutation options to shrink the combinatorial space.",
            file=sys.stderr,
        )
        words = words[:effective_limit]

    if args.merge:
        before = len(words)
        words = merge_with_existing(words, args.merge)
        print(
            f"[*] Merged with '{args.merge}': {before:,} generated + existing -> "
            f"{len(words):,} unique words after de-duplication.",
            file=sys.stderr,
        )
        if len(words) > effective_limit:
            print(
                f"[!] WARNING: Merged total {len(words):,} exceeds limit {effective_limit:,}; "
                f"truncating merged output as well.",
                file=sys.stderr,
            )
            words = words[:effective_limit]

    # Write output
    out_path = args.output
    with open(out_path, "w", encoding="utf-8") as f:
        for w in words:
            f.write(w + "\n")

    final_count = len(words)
    summary = (
        f"[+] Wrote {final_count:,} words to '{out_path}' "
        f"(generated at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')})"
    )
    print(summary, file=sys.stderr)

    if args.count:
        print(final_count)

    print(
        "[i] Reminder: only use this wordlist against accounts/systems you own or "
        "are explicitly authorized to test. See README.md -> 'Legal & Ethical Use'.",
        file=sys.stderr,
    )


if __name__ == "__main__":
    main()
