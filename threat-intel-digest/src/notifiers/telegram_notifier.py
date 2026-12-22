"""
telegram_notifier.py
Envia el reporte diario de threat intelligence a un canal o chat de Telegram.
"""

from __future__ import annotations

import logging
import os
import sys
from datetime import datetime
from pathlib import Path

import requests

logger = logging.getLogger(__name__)

_SRC_DIR = Path(__file__).resolve().parent.parent
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from text_utils import (  # noqa: E402
    escape_html,
    is_safe_http_url,
    mask_telegram_token,
    strip_html,
)

SEVERITY_LABELS = {
    "critical": "[CRITICO]",
    "high": "[ALTO]",
    "medium": "[MEDIO]",
}


def _article_summary(article: dict) -> str:
    raw = article.get("ai_summary", article.get("summary", ""))
    return strip_html(raw)


def _html_link(url: str | None, text: str) -> str:
    safe_text = escape_html(text)
    if is_safe_http_url(url):
        return f'<a href="{escape_html(url)}">{safe_text}</a>'
    return safe_text


def build_message(articles: list[dict], api_data: dict) -> str:
    """
    Construye el texto HTML del mensaje de Telegram a partir de los articulos
    clasificados y los datos de APIs de threat intel.
    """
    today = datetime.now().strftime("%Y-%m-%d")
    lines = [
        f"<b>THREAT INTEL DIGEST — {escape_html(today)}</b>",
        "=" * 36,
        "",
    ]

    if not articles:
        lines.append("No se encontraron items relevantes en las ultimas 24 horas.")
    else:
        for article in articles:
            label = SEVERITY_LABELS.get(article.get("severity", "medium"), "[INFO]")
            title = article.get("title", "Sin titulo")
            lines.append(f"{escape_html(label)} {_html_link(article.get('url'), title)}")
            summary = _article_summary(article)
            if summary:
                lines.append(escape_html(summary))
            source = article.get("source")
            if source:
                lines.append(f"Fuente: {escape_html(source)}")
            lines.append("")

    top_ips = api_data.get("top_abusive_ips") or []
    if top_ips:
        lines.append("<b>IPs mas reportadas (AbuseIPDB):</b>")
        for entry in top_ips:
            lines.append(
                f"  {escape_html(entry.get('ip'))} — Score: "
                f"{escape_html(entry.get('abuse_confidence_score'))} "
                f"| Reportes: {escape_html(entry.get('total_reports'))} "
                f"| Pais: {escape_html(entry.get('country'))}"
            )
        lines.append("")

    otx_pulses = api_data.get("otx_pulses") or []
    if otx_pulses:
        lines.append("<b>Pulsos recientes (AlienVault OTX):</b>")
        for pulse in otx_pulses:
            name = pulse.get("name", "Sin nombre")
            lines.append(f"  {_html_link(pulse.get('url'), name)}")
            meta = (
                f"IOCs: {escape_html(pulse.get('ioc_count', 0))} "
                f"| Autor: {escape_html(pulse.get('author', 'Unknown'))}"
            )
            lines.append(f"  {meta}")
        lines.append("")

    enriched = api_data.get("enriched_iocs") or []
    if enriched:
        lines.append("<b>IOCs enriquecidos:</b>")
        for item in enriched:
            lines.append(f"  {escape_html(item.get('ip'))}")
            vt = item.get("virustotal") or {}
            if vt:
                lines.append(
                    f"    VirusTotal: {escape_html(vt.get('verdict'))} "
                    f"({escape_html(vt.get('malicious_votes'))}/"
                    f"{escape_html(vt.get('total_engines'))})"
                )
            abuse = item.get("abuseipdb") or {}
            if abuse:
                lines.append(
                    f"    AbuseIPDB: score {escape_html(abuse.get('abuse_confidence_score'))}"
                )
            shodan = item.get("shodan") or {}
            if shodan:
                ports = ", ".join(str(p) for p in (shodan.get("open_ports") or [])[:8])
                lines.append(
                    f"    Shodan: {escape_html(shodan.get('org'))} "
                    f"| puertos: {escape_html(ports or 'n/d')}"
                )
        lines.append("")

    lines.append("=" * 36)
    lines.append(f"Items procesados: {len(articles)}")

    return "\n".join(lines)


def send(articles: list[dict], api_data: dict) -> bool:
    """
    Envia el reporte por Telegram.
    Retorna True si el envio fue exitoso, False en caso contrario.
    """
    bot_token = os.getenv("TELEGRAM_BOT_TOKEN")
    chat_id = os.getenv("TELEGRAM_CHAT_ID")

    if not bot_token or not chat_id:
        logger.error("TELEGRAM_BOT_TOKEN o TELEGRAM_CHAT_ID no configurados.")
        return False

    message = build_message(articles, api_data)

    # Telegram tiene un limite de 4096 caracteres por mensaje
    chunks = [message[i:i + 4096] for i in range(0, len(message), 4096)]

    url = f"https://api.telegram.org/bot{bot_token}/sendMessage"

    for chunk in chunks:
        payload = {
            "chat_id": chat_id,
            "text": chunk,
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
        }
        try:
            response = requests.post(url, json=payload, timeout=10)
            response.raise_for_status()
        except requests.RequestException as e:
            logger.error(
                "Error al enviar mensaje a Telegram: %s",
                mask_telegram_token(str(e), bot_token),
            )
            return False

    logger.info("Reporte enviado exitosamente por Telegram.")
    return True
