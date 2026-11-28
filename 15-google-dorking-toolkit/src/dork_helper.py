#!/usr/bin/env python3
"""
dork_helper.py - A curated library of "Google dorking" (advanced search
operator) queries for passive OSINT / attack-surface self-review, with a
helper that fills in your domain and prints ready-to-run queries (and can
open them in your browser).

Google dorking means using a search engine's own advanced operators
(site:, intitle:, ext:, cache:, etc.) to find publicly indexed content -
it queries only what the search engine has already crawled and indexed,
it does not access any system directly.

Usage:
    python3 src/dork_helper.py --domain example.com
    python3 src/dork_helper.py --domain example.com --open   # opens each in a browser tab
    python3 src/dork_helper.py --domain example.com --category "Exposed documents"
"""
import argparse
import json
import webbrowser
from pathlib import Path
from urllib.parse import quote_plus

DORKS_PATH = Path(__file__).parent.parent / "data" / "dorks.json"
SEARCH_ENGINE_URL = "https://www.google.com/search?q="


def load_dorks():
    with open(DORKS_PATH, encoding="utf-8") as f:
        return json.load(f)


def main():
    parser = argparse.ArgumentParser(description="Google dorking query helper (passive OSINT)")
    parser.add_argument("--domain", required=True, help="Your own domain, or one you are authorized to assess")
    parser.add_argument("--category", help="Only show dorks in this category")
    parser.add_argument("--open", action="store_true", help="Open each query in your default web browser")
    args = parser.parse_args()

    dorks = load_dorks()
    if args.category:
        dorks = [d for d in dorks if d["category"].lower() == args.category.lower()]
        if not dorks:
            print(f"[!] No category matching '{args.category}'. Run without --category to see all.")
            return

    print(f"Google dorking queries for: {args.domain}\n")
    for d in dorks:
        query = d["query"].format(domain=args.domain)
        print(f"[{d['category']}]")
        print(f"  Query: {query}")
        print(f"  Why:   {d['explanation']}")
        if args.open:
            url = SEARCH_ENGINE_URL + quote_plus(query)
            print(f"  Opening: {url}")
            webbrowser.open(url)
        print()


if __name__ == "__main__":
    main()
