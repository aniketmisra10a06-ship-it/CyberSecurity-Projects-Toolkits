#!/usr/bin/env python3
"""
generate_links.py - Generates per-recipient tracking links for the local
training-simulation server (server.py), and fills the fictitious email
template with each one, for you to hand out/send through your own,
already-authorized internal training channel.

This script does NOT send any email itself - see README.md for why, and for
how to wire it into your organization's existing, consented training
mailer if you have one.

Usage:
    python3 src/generate_links.py --recipients alice bob charlie
"""
import argparse
import urllib.parse
from pathlib import Path

BASE_URL = "http://127.0.0.1:5050/training-click"
TEMPLATE_PATH = Path(__file__).parent.parent / "templates" / "fictitious_notice.html"


def main():
    parser = argparse.ArgumentParser(description="Generate training-simulation tracking links")
    parser.add_argument("--recipients", nargs="+", required=True,
                         help="Names/IDs of people in this internal, consented exercise")
    args = parser.parse_args()

    template = TEMPLATE_PATH.read_text(encoding="utf-8")
    out_dir = Path(__file__).parent.parent / "generated"
    out_dir.mkdir(exist_ok=True)

    for name in args.recipients:
        link = f"{BASE_URL}?r={urllib.parse.quote(name)}"
        filled = template.replace("{{recipient_name}}", name).replace("{{tracking_link}}", link)
        out_path = out_dir / f"{name}.html"
        out_path.write_text(filled, encoding="utf-8")
        print(f"[*] {name}: {link}  ->  {out_path}")

    print(f"\n[*] Generated {len(args.recipients)} personalized training pages in {out_dir}/")
    print("[*] Start the server with: python3 src/server.py")
    print("[*] View results at: http://127.0.0.1:5050/results")


if __name__ == "__main__":
    main()
