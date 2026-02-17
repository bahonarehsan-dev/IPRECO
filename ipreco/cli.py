# -*- coding: utf-8 -*-
"""
CLI entry point for IPRECO.

Parses arguments, loads API keys from ~/.ipreco/.env, and either:
- Runs insert-key flows (--insert-shodan / --insert-censys) and exits,
- Merges an existing JSON file (-m FILE) and writes result,
- Or runs WHOIS/Shodan/Censys lookups for given IPs (args, file, or stdin).
"""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import output
from .banner import show_banner
from .env_config import insert_censys_keys, insert_shodan_key, load_env_into_os
from .utils import normalize_ips, read_ips_from_stdin


def main() -> None:
    # Insert-key modes: run and exit (before parsing, so --insert-* works without IPs)
    if "--insert-shodan" in sys.argv:
        sys.exit(insert_shodan_key())
    if "--insert-censys" in sys.argv:
        sys.exit(insert_censys_keys())

    # Load keys from ~/.ipreco/.env so they are available if not passed via CLI
    load_env_into_os()

    # Show ASCII banner when user asks for help (-h/--help)
    if "-h" in sys.argv or "--help" in sys.argv:
        show_banner()

    parser = argparse.ArgumentParser(
        description="WHOIS, Shodan and Censys lookup for one or more IPs",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  ipreco 8.8.8.8
  ipreco -f ips.txt
  ipreco --shodan-key YOUR_KEY 1.1.1.1
  ipreco --censys-token TOKEN 8.8.8.8
  ipreco --no-banner 8.8.8.8
  cat ip.txt | ipreco -o ipinfo.json
  ipreco -m ipinfo.json -o merged.json   merge ports in ipreco output file
  ipreco --insert-shodan   save Shodan API key to ~/.ipreco/.env
  ipreco --insert-censys   save Censys API token (Personal Access Token) to ~/.ipreco/.env
        """,
    )
    parser.add_argument("ip", nargs="*", help="One or more IP addresses")
    parser.add_argument("-f", "--file", dest="file", help="File with IP list (one per line)")
    parser.add_argument("-o", "--output", dest="output", metavar="FILE", help="Write JSON results to FILE")
    parser.add_argument("--json", action="store_true", dest="json_output", help="Print JSON to stdout")
    parser.add_argument("--shodan-key", dest="shodan_key", help="Shodan API key (optional, or set via --insert-shodan)")
    parser.add_argument("--censys-token", dest="censys_token", help="Censys API token / Personal Access Token (optional, or set via --insert-censys)")
    parser.add_argument("--censys-id", dest="censys_id", help="Censys API ID (legacy; prefer --censys-token)")
    parser.add_argument("--censys-secret", dest="censys_secret", help="Censys API secret (legacy)")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose output (e.g. CVEs)")
    parser.add_argument("--whois", action="store_true", dest="whois", help="Include WHOIS lookup output")
    parser.add_argument("--merge", action="store_true", dest="merge", help="Merge Shodan and Censys ports into one [Open ports] section per IP")
    parser.add_argument("-m", "--merge-file", dest="merge_file", metavar="FILE", help="Read ipreco JSON output from FILE, merge ports per IP, write result to -o or stdout")
    parser.add_argument("--no-banner", action="store_true", help="Do not show ASCII banner")
    parser.add_argument("--insert-shodan", action="store_true", help="Prompt and save Shodan API key to .env")
    parser.add_argument("--insert-censys", action="store_true", help="Prompt and save Censys API token to .env")
    args = parser.parse_args()

    # -m FILE: read ipreco JSON output, merge ports per IP, write to -o or stdout (no live lookup)
    if args.merge_file:
        try:
            with open(args.merge_file, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, json.JSONDecodeError) as e:
            print(f"Error reading {args.merge_file}: {e}", file=sys.stderr)
            sys.exit(1)
        merged = output.merge_ports_in_json(data)
        json_str = json.dumps(merged, ensure_ascii=False, indent=2)
        if args.output:
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(json_str)
            print(f"Written to {args.output}", file=sys.stderr)
        else:
            print(json_str)
        return

    # Collect IPs: from positional args, from file (-f), or from stdin when piped
    ips = normalize_ips(" ".join(args.ip or []), args.file)
    if not ips and not sys.stdin.isatty():
        ips = read_ips_from_stdin()
    if not ips:
        print("No valid IP given. Provide one or more IPs, a file (-f), or pipe input (e.g. cat ip.txt | ipreco).", file=sys.stderr)
        sys.exit(1)

    # Prefer CLI args, then env from .env
    shodan_key = args.shodan_key or os.environ.get("SHODAN_API_KEY") or None
    censys_token = args.censys_token or os.environ.get("CENSYS_API_TOKEN") or None
    censys_id = args.censys_id or os.environ.get("CENSYS_API_ID") or None
    censys_secret = args.censys_secret or os.environ.get("CENSYS_API_SECRET") or None
    censys_organization_id = os.environ.get("CENSYS_ORGANIZATION_ID") or None

    json_mode = bool(args.output or args.json_output)
    if not args.no_banner and not json_mode and sys.stdin.isatty():
        show_banner()

    if json_mode:
        # Build list of per-IP dicts and write/print JSON
        results: list = []
        for ip in ips:
            results.append(output.gather_one_ip(
                ip,
                shodan_key,
                censys_token,
                censys_id,
                censys_secret,
                censys_organization_id,
                args.verbose,
                include_whois=args.whois,
                merge=args.merge,
            ))
        out = {"ips": results}
        json_str = json.dumps(out, ensure_ascii=False, indent=2)
        if args.output:
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(json_str)
            print(f"Written to {args.output}", file=sys.stderr)
        if args.json_output:
            print(json_str)
    else:
        # Console output: run_one_ip prints WHOIS (if --whois), Shodan, Censys (or merged ports)
        for ip in ips:
            output.run_one_ip(
                ip,
                shodan_key,
                censys_token,
                censys_id,
                censys_secret,
                censys_organization_id,
                args.verbose,
                show_whois=args.whois,
                merge=args.merge,
            )
        print("\nDone.")


if __name__ == "__main__":
    main()
