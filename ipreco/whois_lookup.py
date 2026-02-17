# -*- coding: utf-8 -*-
"""
WHOIS lookup for IPv4 addresses.

Uses the system whois command (e.g. whois 8.8.8.8) to fetch RIPE/ARIN data.
Requires the whois package to be installed on the system.
"""

from __future__ import annotations

import subprocess


def get_whois(ip: str, timeout: int = 15) -> str:
    """
    Run whois on the given IP and return stdout or an error message.
    Timeout prevents hanging on unresponsive registries.
    """
    try:
        out = subprocess.run(
            ["whois", ip],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        if out.returncode == 0 and out.stdout:
            return out.stdout.strip()
        if out.stderr:
            return f"Error: {out.stderr.strip()}"
        return "No result"
    except FileNotFoundError:
        return "whois command not found (install whois)"
    except subprocess.TimeoutExpired:
        return "WHOIS timeout."
    except Exception as e:
        return f"WHOIS error: {e}"
