# -*- coding: utf-8 -*-
"""
IPRECO: IP reconnaissance tool.

Runs WHOIS, Shodan, and Censys lookups for one or more IPv4 addresses.
Supports optional API keys (stored in ~/.ipreco/.env), JSON output, pipe input,
and merging Shodan/Censys port results.

Install: pip install .
Run:     ipreco 8.8.8.8  or  ipreco -f ips.txt
"""

__version__ = "1.0.0"
