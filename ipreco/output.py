# -*- coding: utf-8 -*-
"""
Output formatting and per-IP orchestration.

Runs WHOIS (optional), Shodan, and Censys for a single IP; formats text output
or builds a dict for JSON. Supports merging Shodan and Censys ports by port number.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from . import censys_lookup, shodan_lookup, whois_lookup


def gather_one_ip(
    ip: str,
    shodan_key: Optional[str],
    censys_token: Optional[str],
    censys_id: Optional[str],
    censys_secret: Optional[str],
    censys_organization_id: Optional[str],
    verbose: bool,
    include_whois: bool = False,
    merge: bool = False,
) -> Dict[str, Any]:
    """
    Run WHOIS (if include_whois), Shodan, and Censys for one IP.
    Return a dict for JSON: either full {ip, whois?, shodan, censys} or merged {ip, ports}.
    """
    out: Dict[str, Any] = {"ip": ip, "shodan": {}, "censys": {}}
    if include_whois:
        out["whois"] = whois_lookup.get_whois(ip)

    # Shodan lookup and normalize port list
    shodan_result = shodan_lookup.get_shodan(ip, api_key=shodan_key)
    shodan_ports = shodan_lookup.shodan_ports_and_info(shodan_result) if "error" not in shodan_result else []
    shodan_out: Dict[str, Any] = {
        "source": shodan_result.get("source", "Shodan"),
        "error": shodan_result.get("error"),
        "open_ports": [
            {"port": p["port"], "proto": p.get("proto", "tcp"), "product": p.get("product", ""), "banner": (p.get("banner") or "")[:200]}
            for p in sorted(shodan_ports, key=lambda x: x["port"])
        ],
    }
    if verbose and shodan_result.get("vulns"):
        shodan_out["vulns"] = shodan_result["vulns"][:10]

    # Censys lookup and normalize port list
    censys_ports: List[Dict[str, Any]] = []
    censys_out: Dict[str, Any] = {"source": "Censys (API)", "error": "No API key", "open_ports": []}
    if censys_token or (censys_id and censys_secret):
        censys_result = censys_lookup.get_censys(
            ip,
            api_token=censys_token,
            api_id=censys_id,
            api_secret=censys_secret,
            organization_id=censys_organization_id,
        )
        censys_out["error"] = censys_result.get("error")
        censys_out["source"] = censys_result.get("source", "Censys")
        if "error" not in censys_result:
            censys_ports = censys_lookup.censys_ports_and_info(censys_result)
            censys_out["open_ports"] = [
                {"port": p["port"], "proto": p.get("proto", "tcp"), "product": p.get("product", ""), "banner": (p.get("banner") or "")[:200]}
                for p in sorted(censys_ports, key=lambda x: x["port"])
            ]

    # Merged output: only ip + ports (one entry per port number, sources combined)
    if merge:
        merged = merge_ports_by_port(shodan_ports, censys_ports)
        return {
            "ip": ip,
            "ports": [
                {"port": p["port"], "proto": p.get("proto", "tcp"), "product": p.get("product", ""), "banner": (p.get("banner") or "")[:200], "sources": p.get("sources", [])}
                for p in merged
            ],
        }
    out["shodan"] = shodan_out
    out["censys"] = censys_out
    return out


def format_port_line(p: Dict[str, Any]) -> str:
    """Format a single port entry for console output (e.g. '  Port 80/tcp — nginx')."""
    extra = []
    if p.get("product"):
        extra.append(p["product"])
    if p.get("banner"):
        extra.append((p["banner"][:80]).replace("\n", " "))
    suffix = " — " + " | ".join(extra) if extra else ""
    return f"  Port {p['port']}/{p.get('proto', 'tcp')}{suffix}"


def merge_ports(
    shodan_ports: List[Dict[str, Any]],
    censys_ports: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """
    Merge port lists by (port, proto). Same port+proto from both sources
    get one entry with combined product/banner and sources list.
    """
    by_key: Dict[tuple, Dict[str, Any]] = {}
    for p in shodan_ports:
        key = (p["port"], p.get("proto", "tcp"))
        by_key[key] = {
            "port": p["port"],
            "proto": p.get("proto", "tcp"),
            "product": p.get("product") or "",
            "banner": (p.get("banner") or "")[:200],
            "sources": ["shodan"],
        }
    for p in censys_ports:
        key = (p["port"], p.get("proto", "tcp"))
        if key in by_key:
            entry = by_key[key]
            if not entry["product"] and p.get("product"):
                entry["product"] = p.get("product", "")
            if not entry["banner"] and p.get("banner"):
                entry["banner"] = (p.get("banner") or "")[:200]
            entry["sources"].append("censys")
        else:
            by_key[key] = {
                "port": p["port"],
                "proto": p.get("proto", "tcp"),
                "product": p.get("product") or "",
                "banner": (p.get("banner") or "")[:200],
                "sources": ["censys"],
            }
    return sorted(by_key.values(), key=lambda x: x["port"])


def merge_ports_by_port(
    shodan_ports: List[Dict[str, Any]],
    censys_ports: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """
    Merge by port number only: one entry per port. If Shodan has 5353/tcp and
    Censys has 5353/udp, result is one entry for 5353 with sources [shodan, censys].
    """
    by_port: Dict[int, Dict[str, Any]] = {}
    for p in shodan_ports:
        port = p["port"]
        if port not in by_port:
            by_port[port] = {
                "port": port,
                "proto": p.get("proto", "tcp"),
                "product": p.get("product") or "",
                "banner": (p.get("banner") or "")[:200],
                "sources": ["shodan"],
            }
        else:
            if not by_port[port]["product"] and p.get("product"):
                by_port[port]["product"] = p.get("product", "")
            if not by_port[port]["banner"] and p.get("banner"):
                by_port[port]["banner"] = (p.get("banner") or "")[:200]
            if "shodan" not in by_port[port]["sources"]:
                by_port[port]["sources"].append("shodan")
    for p in censys_ports:
        port = p["port"]
        if port not in by_port:
            by_port[port] = {
                "port": port,
                "proto": p.get("proto", "tcp"),
                "product": p.get("product") or "",
                "banner": (p.get("banner") or "")[:200],
                "sources": ["censys"],
            }
        else:
            if not by_port[port]["product"] and p.get("product"):
                by_port[port]["product"] = p.get("product", "")
            if not by_port[port]["banner"] and p.get("banner"):
                by_port[port]["banner"] = (p.get("banner") or "")[:200]
            if "censys" not in by_port[port]["sources"]:
                by_port[port]["sources"].append("censys")
    return sorted(by_port.values(), key=lambda x: x["port"])


def merge_ports_in_json(data: Dict[str, Any]) -> Dict[str, Any]:
    """
    Take ipreco JSON output (e.g. from -o file). For each IP, merge
    shodan.open_ports and censys.open_ports by port; return { ips: [ { ip, ports }, ... ] }.
    """
    ips = data.get("ips", [])
    result = []
    for entry in ips:
        shodan_ports = (entry.get("shodan") or {}).get("open_ports", [])
        censys_ports = (entry.get("censys") or {}).get("open_ports", [])
        s_list = [{"port": p["port"], "proto": p.get("proto", "tcp"), "product": p.get("product", ""), "banner": (p.get("banner") or "")[:200]} for p in shodan_ports]
        c_list = [{"port": p["port"], "proto": p.get("proto", "tcp"), "product": p.get("product", ""), "banner": (p.get("banner") or "")[:200]} for p in censys_ports]
        merged = merge_ports_by_port(s_list, c_list)
        result.append({
            "ip": entry.get("ip", ""),
            "ports": [
                {"port": p["port"], "proto": p.get("proto", "tcp"), "product": p.get("product", ""), "banner": (p.get("banner") or "")[:200], "sources": p.get("sources", [])}
                for p in merged
            ],
        })
    return {"ips": result}


def run_one_ip(
    ip: str,
    shodan_key: Optional[str],
    censys_token: Optional[str],
    censys_id: Optional[str],
    censys_secret: Optional[str],
    censys_organization_id: Optional[str],
    verbose: bool,
    show_whois: bool = False,
    merge: bool = False,
) -> None:
    """
    Run WHOIS (if show_whois), Shodan, and Censys for one IP and print to stdout.
    If merge: single [Open ports] section with merged list; else separate [Shodan] and [Censys].
    """
    print("\n" + "=" * 60)
    print(f"IP: {ip}")
    print("=" * 60)

    if show_whois:
        print("\n[WHOIS]")
        print(whois_lookup.get_whois(ip))

    # Fetch both sources once (used for merge or separate sections)
    shodan_result = shodan_lookup.get_shodan(ip, api_key=shodan_key)
    shodan_ports = shodan_lookup.shodan_ports_and_info(shodan_result) if "error" not in shodan_result else []
    censys_result: Optional[Dict[str, Any]] = None
    censys_ports: List[Dict[str, Any]] = []
    if censys_token or (censys_id and censys_secret):
        censys_result = censys_lookup.get_censys(
            ip,
            api_token=censys_token,
            api_id=censys_id,
            api_secret=censys_secret,
            organization_id=censys_organization_id,
        )
        if "error" not in censys_result:
            censys_ports = censys_lookup.censys_ports_and_info(censys_result)

    if merge:
        merged = merge_ports_by_port(shodan_ports, censys_ports)
        print("\n[Open ports]")
        if merged:
            for p in merged:
                print(format_port_line(p))
        else:
            print("  No open ports found.")
        if verbose and shodan_result.get("vulns"):
            print("  Vulnerabilities (CVEs):", ", ".join(shodan_result["vulns"][:10]))
    else:
        print("\n[Shodan]")
        if "error" in shodan_result:
            print(f"  Error: {shodan_result['error']}")
        else:
            print(f"  Source: {shodan_result.get('source', 'Shodan')}")
            if shodan_ports:
                print("  Open ports and brief info:")
                for p in sorted(shodan_ports, key=lambda x: x["port"]):
                    print(format_port_line(p))
            else:
                print("  No open ports found.")
            if verbose and shodan_result.get("vulns"):
                print("  Vulnerabilities (CVEs):", ", ".join(shodan_result["vulns"][:10]))

        print("\n[Censys]")
        if censys_result is None:
            print("  (No API key. Censys requires a token: use ipreco --insert-censys to save one.)")
        elif "error" in censys_result:
            print(f"  Error: {censys_result['error']}")
        else:
            print(f"  Source: {censys_result.get('source', 'Censys')}")
            if censys_ports:
                print("  Open ports and brief info:")
                for p in sorted(censys_ports, key=lambda x: x["port"]):
                    print(format_port_line(p))
            else:
                print("  No open ports found.")
