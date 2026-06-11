#!/usr/bin/env python3
"""Diff the CISA KEV catalog against the last run and report new entries.

New KEV entries should trigger expedited patching the same day they land —
this closes the gap between CISA publishing and your team noticing.
Exit codes: 0 = nothing new, 1 = new entries found.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import date
from pathlib import Path

import requests

KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)
STATE_FILE = Path(__file__).parent / ".kev_state.json"


def fetch_catalog() -> list[dict]:
    resp = requests.get(KEV_URL, timeout=30)
    resp.raise_for_status()
    return resp.json()["vulnerabilities"]


def format_entry(vuln: dict) -> str:
    return (
        f"{vuln['cveID']}  {vuln['vendorProject']}  {vuln['vulnerabilityName']}\n"
        f"  due {vuln.get('dueDate', '?')} | "
        f"ransomware: {vuln.get('knownRansomwareCampaignUse', 'Unknown')} | "
        f"action: {vuln.get('requiredAction', '')[:80]}"
    )


def post_webhook(url: str, new_entries: list[dict]) -> None:
    lines = [f"**{len(new_entries)} new KEV entries ({date.today()})**", ""]
    lines += [format_entry(v) for v in new_entries]
    resp = requests.post(url, json={"text": "\n".join(lines)}, timeout=15)
    resp.raise_for_status()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--webhook", help="Teams/Slack incoming webhook URL")
    parser.add_argument("--vendors", nargs="*",
                        help="only report these vendors (case-insensitive)")
    parser.add_argument("--state-file", type=Path, default=STATE_FILE)
    args = parser.parse_args()

    catalog = fetch_catalog()
    current_ids = {v["cveID"] for v in catalog}

    if not args.state_file.exists():
        args.state_file.write_text(json.dumps(sorted(current_ids)))
        print(f"Seeded state with {len(current_ids)} entries. "
              f"Future runs will report the diff.")
        return

    known_ids = set(json.loads(args.state_file.read_text()))
    new_entries = [v for v in catalog if v["cveID"] not in known_ids]

    if args.vendors:
        wanted = {v.lower() for v in args.vendors}
        new_entries = [
            v for v in new_entries if v["vendorProject"].lower() in wanted
        ]

    args.state_file.write_text(json.dumps(sorted(current_ids)))

    if not new_entries:
        print("No new KEV entries.")
        return

    print(f"{len(new_entries)} new KEV entries:\n")
    for vuln in new_entries:
        print(format_entry(vuln) + "\n")

    if args.webhook:
        post_webhook(args.webhook, new_entries)

    sys.exit(1)


if __name__ == "__main__":
    main()
