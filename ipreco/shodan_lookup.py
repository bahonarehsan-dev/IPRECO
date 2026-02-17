# -*- coding: utf-8 -*-
"""
Shodan lookup: full API (with key) or free InternetDB (no key).

With API key: uses Shodan host API for full banner/service data.
Without key: uses https://internetdb.shodan.io/{ip} for open ports, hostnames, CVEs.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

import requests

try:
    import shodan
    SHODAN_AVAILABLE = True
except ImportError:
    SHODAN_AVAILABLE = False


def get_shodan_with_key(api_key: str, ip: str) -> Dict[str, Any]:
    """Query Shodan host API with API key; returns full host data including banners."""
    if not SHODAN_AVAILABLE:
        return {"error": "shodan module not installed."}
    try:
        api = shodan.Shodan(api_key)
        host = api.host(ip)
        return {
            "source": "Shodan (API)",
            "ports": [],
            "data": host,
        }
    except Exception as e:
        return {"error": str(e), "source": "Shodan (API)"}


def get_shodan_free(ip: str, timeout: int = 15) -> Dict[str, Any]:
    """
    Query Shodan InternetDB (no API key required).
    Returns ports, hostnames, tags, vulns (CVEs), cpes.
    """
    url = f"https://internetdb.shodan.io/{ip}"
    try:
        r = requests.get(url, timeout=timeout)
        r.raise_for_status()
        data = r.json()
        return {
            "source": "Shodan InternetDB (free)",
            "ports": data.get("ports", []),
            "hostnames": data.get("hostnames", []),
            "tags": data.get("tags", []),
            "vulns": data.get("vulns", []),
            "cpes": data.get("cpes", []),
        }
    except requests.RequestException as e:
        return {"error": str(e), "source": "Shodan InternetDB"}
    except Exception as e:
        return {"error": str(e), "source": "Shodan InternetDB"}


def get_shodan(ip: str, api_key: Optional[str] = None, timeout: int = 15) -> Dict[str, Any]:
    """Query Shodan: use full API if api_key given, else InternetDB."""
    if api_key:
        return get_shodan_with_key(api_key, ip)
    return get_shodan_free(ip, timeout=timeout)


def shodan_ports_and_info(host_data: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    Extract open ports and brief service info from Shodan host or InternetDB response.
    Returns list of dicts with port, proto, product, banner.
    """
    result: List[Dict[str, Any]] = []
    # Shodan API: host_data["data"] is the host object, host["data"] is list of services
    host = host_data.get("data")
    if isinstance(host, dict) and host.get("data"):
        for item in host.get("data", []):
            port = item.get("port")
            if port is None:
                continue
            result.append({
                "port": port,
                "proto": item.get("transport", "tcp"),
                "product": item.get("product") or item.get("version") or "",
                "banner": (item.get("data") or "")[:200],
            })
        return result
    # InternetDB: host_data["ports"] is a list of port numbers (no banner)
    if "ports" in host_data:
        for port in host_data["ports"]:
            result.append({
                "port": port,
                "proto": "tcp",
                "product": "",
                "banner": "",
            })
    return result
