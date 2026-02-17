# -*- coding: utf-8 -*-
"""
Censys lookup: Platform API (token) or legacy Search API (API ID + secret).

Platform API (token): https://api.platform.censys.io/v3/global/asset/host/{ip}
Legacy (id+secret): uses censys-python CensysHosts for search.censys.io.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

import requests

try:
    from censys.search import CensysHosts
    CENSYS_AVAILABLE = True
except ImportError:
    CENSYS_AVAILABLE = False

# Platform API v3 host view (Personal Access Token; search.censys.io uses ID+Secret)
CENSYS_PLATFORM_HOST_URL = "https://api.platform.censys.io/v3/global/asset/host/{ip}"


def get_censys_with_token(
    api_token: str,
    ip: str,
    organization_id: Optional[str] = None,
    timeout: int = 15,
) -> Dict[str, Any]:
    """
    Query Censys Platform API v3 host view using Bearer token (Personal Access Token).
    Optional organization_id for Starter/Enterprise plans.
    """
    url = CENSYS_PLATFORM_HOST_URL.format(ip=ip)
    headers = {
        "Authorization": f"Bearer {api_token}",
        "Accept": "application/vnd.censys.api.v3.host.v1+json",
    }
    if organization_id:
        headers["X-Organization-ID"] = organization_id
    params = {}
    if organization_id:
        params["organization_id"] = organization_id
    try:
        r = requests.get(url, headers=headers, params=params or None, timeout=timeout)
        r.raise_for_status()
        data = r.json()
        # Platform API returns { "result": { "resource": { "ip", "services", ... }, ... } }
        result = data.get("result", {})
        resource = result.get("resource", result) if isinstance(result, dict) else result
        return {
            "source": "Censys (API)",
            "data": resource,
        }
    except requests.RequestException as e:
        return {"error": str(e), "source": "Censys (API)"}
    except Exception as e:
        return {"error": str(e), "source": "Censys (API)"}


def get_censys_with_credentials(api_id: str, api_secret: str, ip: str) -> Dict[str, Any]:
    """Query Censys host view using legacy API ID and secret (search.censys.io)."""
    if not CENSYS_AVAILABLE:
        return {"error": "censys module not installed."}
    try:
        h = CensysHosts(api_id=api_id, api_secret=api_secret)
        host = h.view(ip)
        return {
            "source": "Censys (API)",
            "data": host,
        }
    except Exception as e:
        return {"error": str(e), "source": "Censys (API)"}


def get_censys(
    ip: str,
    api_token: Optional[str] = None,
    api_id: Optional[str] = None,
    api_secret: Optional[str] = None,
    organization_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Query Censys host view.
    Prefer api_token (Platform API); else api_id + api_secret (Legacy Search API).
    """
    if api_token:
        return get_censys_with_token(api_token, ip, organization_id=organization_id)
    if api_id and api_secret:
        return get_censys_with_credentials(api_id, api_secret, ip)
    return {"error": "Censys requires API token or API ID + secret.", "source": "Censys (API)"}


def censys_ports_and_info(host_data: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    Extract open ports and brief service info from Censys host response.
    Handles both Legacy Search API and Platform API v3 response shapes.
    """
    result: List[Dict[str, Any]] = []
    data = host_data.get("data") or host_data
    services = data.get("services", []) if isinstance(data, dict) else []
    for svc in services:
        port = svc.get("port")
        if port is None:
            continue
        # Legacy: service.service.name, service_name; Platform: protocol, etc.
        product = (
            (svc.get("service") or {}).get("name")
            or svc.get("service_name")
            or svc.get("protocol")
            or ""
        )
        banner = (
            svc.get("banner")
            or svc.get("extended_service_name")
            or (svc.get("server") if isinstance(svc.get("server"), str) else "")
            or ""
        )[:200]
        result.append({
            "port": port,
            "proto": svc.get("transport_protocol", "tcp"),
            "product": product,
            "banner": banner,
        })
    return result
