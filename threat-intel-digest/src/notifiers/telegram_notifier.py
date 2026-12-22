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
TELEGRAM_MAX_LEN = 4096


def _safe_html_cut(text: str, limit: int) -> int:
    """Elige un corte que no parta etiquetas HTML ni entidades. 0 si no hay corte seguro."""
    cut = min(limit, len(text))
    window = text[:cut]

    last_lt = window.rfind("<")
    last_gt = window.rfind(">")
    if last_lt > last_gt:
        cut = last_lt

    window = text[:cut]
    last_amp = window.rfind("&")
    last_semi = window.rfind(";")
    if last_amp > last_semi:
        cut = last_amp

    prefix = text[:cut]
    for tag in ("a", "b"):
        last_open = prefix.rfind(f"<{tag}")
        last_close = prefix.rfind(f"</{tag}>")
        if last_open > last_close:
            cut = last_open

    return max(cut, 0)


def _split_open_tag(text: str, limit: int) -> tuple[str, str, str] | None:
    """Si el fragmento empieza con un <a>/<b> demasiado largo, lo parte y lo reabre."""
    if not text.startswith(("<a", "<b")):
        return None
    open_end = text.find(">")
    if open_end == -1:
        return None
    open_tag = text[: open_end + 1]
    tag_name = "a" if text.startswith("<a") else "b"
    close_tag = f"</{tag_name}>"
    budget = limit - len(close_tag)
    if budget <= len(open_tag):
        return None

    inner_cut = min(budget, len(text))
    window = text[:inner_cut]
    last_amp = window.rfind("&")
    last_semi = window.rfind(";")
    if last_amp > last_semi:
        inner_cut = last_amp
    if inner_cut <= len(open_tag):
        return None

    chunk = text[:inner_cut] + close_tag
    rest = text[inner_cut:]
    reopen = "" if rest.startswith(close_tag) else open_tag
    return chunk, rest, reopen


def split_html_message(message: str, limit: int = TELEGRAM_MAX_LEN) -> list[str]:
    """Parte un mensaje HTML respetando el limite de Telegram."""
    if len(message) <= limit:
        return [message]

    chunks: list[str] = []
    remaining = message
    reopen = ""
    while remaining or reopen:
        current = reopen + remaining
        reopen = ""
        if len(current) <= limit:
            if current:
                chunks.append(current)
            break

        cut = _safe_html_cut(current, limit)
        if cut <= 0:
            split = _split_open_tag(current, limit)
            if split is None:
                chunk = current[:limit]
                chunks.append(chunk)
                remaining = current[limit:]
                continue
            chunk, remaining, reopen = split
            chunks.append(chunk)
            continue

        newline = current.rfind("\n", 0, cut)
        if newline >= limit // 2:
            candidate = newline + 1
            # No mover el corte a un salto de linea que deje una etiqueta abierta.
            if _safe_html_cut(current, candidate) == candidate:
                cut = candidate

        chunk = current[:cut].rstrip("\n")
        if not chunk:
            chunk = current[:limit]
            cut = len(chunk)
        chunks.append(chunk)
        remaining = current[cut:].lstrip("\n")
    return chunks


def _article_summary(article: dict) -> str:
    raw = article.get("ai_summary", article.get("summary", ""))
    return strip_html(raw)


def _html_link(url: str | None, text: str | None) -> str:
    safe_text = escape_html(" ".join(str(text or "").split()))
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
    chunks = split_html_message(message)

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
