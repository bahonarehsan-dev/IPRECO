# -*- coding: utf-8 -*-
"""
IP validation and list normalization.

Provides IPv4 validation, reading IPs from CLI args, file path, or stdin (pipe).
"""

from __future__ import annotations

import re
import sys
from typing import List, Optional


def is_valid_ip(ip: str) -> bool:
    """Return True if the string is a valid IPv4 address."""
    v4 = re.match(
        r"^(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}"
        r"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])$",
        ip.strip(),
    )
    return bool(v4)


def normalize_ips(input_str: str, path: Optional[str]) -> List[str]:
    """
    Collect unique valid IPs from command-line string and/or file path.
    Lines in file can contain # comments; empty lines are skipped.
    """
    ips: List[str] = []
    if path:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    # Strip inline comments (from # to end of line)
                    line = line.strip().split("#")[0].strip()
                    if line and is_valid_ip(line):
                        ips.append(line)
        except OSError as e:
            print(f"Error reading file: {e}", file=sys.stderr)
            sys.exit(1)
    if input_str:
        for part in re.split(r"[\s,;]+", input_str.strip()):
            part = part.strip()
            if part and is_valid_ip(part):
                ips.append(part)
    # Preserve order, remove duplicates
    return list(dict.fromkeys(ips))


def read_ips_from_stdin() -> List[str]:
    """
    Read IP addresses from stdin (e.g. cat ip.txt | ipreco).
    One IP per line or space/comma/semicolon separated.
    """
    ips: List[str] = []
    for line in sys.stdin:
        line = line.strip().split("#")[0].strip()
        if not line:
            continue
        for part in re.split(r"[\s,;]+", line):
            part = part.strip()
            if part and is_valid_ip(part):
                ips.append(part)
    return list(dict.fromkeys(ips))
