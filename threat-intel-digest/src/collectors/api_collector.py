"""
api_collector.py
Consulta APIs de threat intelligence (VirusTotal, AbuseIPDB, AlienVault OTX, Shodan)
para enriquecer el reporte con IOCs, reputacion de IPs y analisis de hashes.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import re
import sys
from pathlib import Path

import requests

logger = logging.getLogger(__name__)

_SRC_DIR = Path(__file__).resolve().parent.parent
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from text_utils import mask_shodan_key  # noqa: E402

VIRUSTOTAL_BASE = "https://www.virustotal.com/api/v3"
ABUSEIPDB_BASE = "https://api.abuseipdb.com/api/v2"
OTX_BASE = "https://otx.alienvault.com/api/v1"
SHODAN_BASE = "https://api.shodan.io"

API_ERRORS = (requests.RequestException, ValueError, KeyError, TypeError)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IPV6_RE = re.compile(r"\b(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}\b")
VERSION_CONTEXT_RE = re.compile(
    r"(?:version|ver\.?|release|build|firmware)\s*[:=]?\s*$",
    re.IGNORECASE,
)
DEFAULT_MAX_IOCS = 5


def _is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _max_ioc_enrichment() -> int:
    raw = os.getenv("MAX_IOC_ENRICHMENT", str(DEFAULT_MAX_IOCS))
    try:
        value = int(str(raw).strip())
    except (TypeError, ValueError):
        logger.warning(
            "MAX_IOC_ENRICHMENT invalido (%r). Usando %s.",
            raw,
            DEFAULT_MAX_IOCS,
        )
        return DEFAULT_MAX_IOCS
    return max(value, 0)


def _is_version_like_ipv4(text: str, start: int, end: int) -> bool:
    """Descarta dotted quads que aparecen como versiones de software."""
    prefix = text[max(0, start - 24):start]
    suffix = text[end:end + 2]
    if suffix.startswith(".") and len(text) > end + 1 and text[end + 1].isdigit():
        return True
    if re.search(r"(?:^|[^A-Za-z0-9])[vV]$", prefix):
        return True
    return VERSION_CONTEXT_RE.search(prefix) is not None


def extract_public_ips(*texts: str | None, limit: int | None = None) -> list[str]:
    """Extrae IPs publicas IPv4/IPv6 de textos, sin duplicados."""
    if limit is not None and limit <= 0:
        return []

    found: list[str] = []
    seen: set[str] = set()

    for text in texts:
        if not text:
            continue
        raw = str(text)
        matches: list[tuple[int, int, str, bool]] = []
        for match in IPV4_RE.finditer(raw):
            matches.append((match.start(), match.end(), match.group(), True))
        for match in IPV6_RE.finditer(raw):
            matches.append((match.start(), match.end(), match.group(), False))
        matches.sort(key=lambda item: item[0])

        for start, end, candidate, is_ipv4 in matches:
            if candidate in seen or not _is_public_ip(candidate):
                continue
            if is_ipv4 and _is_version_like_ipv4(raw, start, end):
                continue
            if limit is not None and len(found) >= limit:
                return found
            seen.add(candidate)
            found.append(candidate)

    return found


def get_virustotal_ip_report(ip: str) -> dict | None:
    """
    Consulta la reputacion de una IP en VirusTotal.
    Retorna un resumen con el veredicto y cantidad de detecciones.
    """
    api_key = os.getenv("VIRUSTOTAL_API_KEY")
    if not api_key:
        logger.warning("VIRUSTOTAL_API_KEY no configurada. Saltando consulta.")
        return None

    url = f"{VIRUSTOTAL_BASE}/ip_addresses/{ip}"
    headers = {"x-apikey": api_key}

    try:
        response = requests.get(url, headers=headers, timeout=10)
        response.raise_for_status()
        data = response.json()

        stats = data["data"]["attributes"]["last_analysis_stats"]
        malicious = stats.get("malicious", 0)
        total = sum(stats.values())

        return {
            "ip": ip,
            "malicious_votes": malicious,
            "total_engines": total,
            "verdict": "malicious" if malicious > 3 else "clean",
        }

    except API_ERRORS as e:
        logger.error(f"Error consultando VirusTotal para IP {ip}: {e}")
        return None


def get_abuseipdb_report(ip: str, max_age_days: int = 30) -> dict | None:
    """
    Consulta AbuseIPDB para obtener el historial de reportes de una IP.
    Retorna el abuse confidence score y cantidad de reportes.
    """
    api_key = os.getenv("ABUSEIPDB_API_KEY")
    if not api_key:
        logger.warning("ABUSEIPDB_API_KEY no configurada. Saltando consulta.")
        return None

    url = f"{ABUSEIPDB_BASE}/check"
    headers = {"Key": api_key, "Accept": "application/json"}
    params = {"ipAddress": ip, "maxAgeInDays": max_age_days, "verbose": False}

    try:
        response = requests.get(url, headers=headers, params=params, timeout=10)
        response.raise_for_status()
        data = response.json()["data"]

        return {
            "ip": ip,
            "abuse_confidence_score": data.get("abuseConfidenceScore", 0),
            "total_reports": data.get("totalReports", 0),
            "country": data.get("countryCode", "Unknown"),
            "isp": data.get("isp", "Unknown"),
            "is_tor": data.get("isTor", False),
        }

    except API_ERRORS as e:
        logger.error(f"Error consultando AbuseIPDB para IP {ip}: {e}")
        return None


def get_top_abusive_ips(limit: int = 5) -> list[dict]:
    """
    Obtiene las IPs mas reportadas en AbuseIPDB en las ultimas 24hs.
    Usa el endpoint /blacklist.
    """
    api_key = os.getenv("ABUSEIPDB_API_KEY")
    if not api_key:
        logger.warning("ABUSEIPDB_API_KEY no configurada. Saltando blacklist.")
        return []

    url = f"{ABUSEIPDB_BASE}/blacklist"
    headers = {"Key": api_key, "Accept": "application/json"}
    params = {"confidenceMinimum": 90, "limit": limit}

    try:
        response = requests.get(url, headers=headers, params=params, timeout=10)
        response.raise_for_status()
        entries = response.json().get("data") or []

        return [
            {
                "ip": e.get("ipAddress"),
                "abuse_confidence_score": e.get("abuseConfidenceScore"),
                "total_reports": e.get("totalReports"),
                "country": e.get("countryCode"),
                "last_reported": e.get("lastReportedAt"),
            }
            for e in entries
        ]

    except API_ERRORS as e:
        logger.error(f"Error obteniendo blacklist de AbuseIPDB: {e}")
        return []


def get_otx_latest_pulses(limit: int = 5) -> list[dict]:
    """
    Obtiene los pulsos mas recientes de AlienVault OTX.
    Cada pulso representa una campana de amenaza con IOCs asociados.
    """
    api_key = os.getenv("OTX_API_KEY")
    if not api_key:
        logger.warning("OTX_API_KEY no configurada. Saltando consulta a AlienVault OTX.")
        return []

    url = f"{OTX_BASE}/pulses/subscribed"
    headers = {"X-OTX-API-KEY": api_key}
    params = {"limit": limit}

    try:
        response = requests.get(url, headers=headers, params=params, timeout=10)
        response.raise_for_status()
        pulses = response.json().get("results") or []

        parsed = []
        for p in pulses:
            indicators = p.get("indicators") or []
            parsed.append({
                "name": p.get("name", "Sin nombre"),
                "description": p.get("description", ""),
                "author": p.get("author_name", "Unknown"),
                "tags": p.get("tags") or [],
                "ioc_count": len(indicators),
                "indicators": [
                    ind.get("indicator") if isinstance(ind, dict) else str(ind)
                    for ind in indicators
                ],
                "created": p.get("created", ""),
                "url": f"https://otx.alienvault.com/pulse/{p.get('id', '')}",
            })
        return parsed

    except API_ERRORS as e:
        logger.error(f"Error consultando AlienVault OTX: {e}")
        return []


def get_shodan_ip_info(ip: str) -> dict | None:
    """
    Consulta Shodan para obtener informacion de puertos abiertos y servicios
    expuestos de una IP determinada.
    """
    api_key = os.getenv("SHODAN_API_KEY")
    if not api_key:
        logger.warning("SHODAN_API_KEY no configurada. Saltando consulta a Shodan.")
        return None

    url = f"{SHODAN_BASE}/shodan/host/{ip}"
    params = {"key": api_key}

    try:
        response = requests.get(url, params=params, timeout=10)
        response.raise_for_status()
        data = response.json()

        vulns = data.get("vulns") or {}
        if isinstance(vulns, dict):
            vuln_list = list(vulns.keys())
        else:
            vuln_list = list(vulns)

        return {
            "ip": ip,
            "org": data.get("org", "Unknown"),
            "country": data.get("country_name", "Unknown"),
            "open_ports": data.get("ports") or [],
            "hostnames": data.get("hostnames") or [],
            "vulnerabilities": vuln_list,
        }

    except API_ERRORS as e:
        logger.error(
            f"Error consultando Shodan para IP {ip}: {mask_shodan_key(str(e))}"
        )
        return None


def _collect_candidate_ips(
    articles: list[dict] | None,
    otx_pulses: list[dict],
    limit: int,
) -> list[str]:
    texts: list[str] = []
    for article in articles or []:
        texts.extend([
            article.get("title"),
            article.get("summary"),
            article.get("ai_summary"),
            article.get("url"),
        ])
    for pulse in otx_pulses:
        texts.extend([
            pulse.get("name"),
            pulse.get("description"),
        ])
        for indicator in pulse.get("indicators") or []:
            texts.append(indicator)
    return extract_public_ips(*texts, limit=limit)


def enrich_public_ips(ips: list[str]) -> list[dict]:
    """
    Enriquece IPs publicas con VirusTotal, AbuseIPDB y Shodan
    cuando las API keys correspondientes estan configuradas.
    """
    has_vt = bool(os.getenv("VIRUSTOTAL_API_KEY"))
    has_abuse = bool(os.getenv("ABUSEIPDB_API_KEY"))
    has_shodan = bool(os.getenv("SHODAN_API_KEY"))

    if not ips or not (has_vt or has_abuse or has_shodan):
        return []

    enriched = []
    for ip in ips:
        entry: dict = {"ip": ip}
        if has_vt:
            report = get_virustotal_ip_report(ip)
            if report:
                entry["virustotal"] = report
        if has_abuse:
            report = get_abuseipdb_report(ip)
            if report:
                entry["abuseipdb"] = report
        if has_shodan:
            report = get_shodan_ip_info(ip)
            if report:
                entry["shodan"] = report
        if len(entry) > 1:
            enriched.append(entry)

    return enriched


def collect_all(articles: list[dict] | None = None) -> dict:
    """
    Punto de entrada principal del modulo.
    Retorna un diccionario con todos los datos recopilados desde APIs.
    """
    top_ips = get_top_abusive_ips(limit=5)
    otx_pulses = get_otx_latest_pulses(limit=5)
    max_iocs = _max_ioc_enrichment()
    candidate_ips = _collect_candidate_ips(articles, otx_pulses, limit=max_iocs)
    enriched_iocs = enrich_public_ips(candidate_ips)

    return {
        "top_abusive_ips": top_ips,
        "otx_pulses": otx_pulses,
        "enriched_iocs": enriched_iocs,
    }
