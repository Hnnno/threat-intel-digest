"""
email_notifier.py
Envia el reporte diario de threat intelligence por email usando SMTP.
Compatible con Gmail usando contrasenas de aplicacion.
"""

from __future__ import annotations

import logging
import os
import smtplib
import sys
from datetime import datetime
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from pathlib import Path

logger = logging.getLogger(__name__)

_SRC_DIR = Path(__file__).resolve().parent.parent
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from text_utils import escape_html, is_safe_http_url, strip_html  # noqa: E402

SEVERITY_LABELS = {
    "critical": "[CRITICO]",
    "high": "[ALTO]",
    "medium": "[MEDIO]",
}

DEFAULT_SMTP_HOST = "smtp.gmail.com"
DEFAULT_SMTP_PORT = 465


def _env_flag(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _smtp_settings() -> tuple[str, int, bool]:
    host = os.getenv("SMTP_HOST", DEFAULT_SMTP_HOST)
    try:
        port = int(os.getenv("SMTP_PORT", str(DEFAULT_SMTP_PORT)))
    except ValueError:
        logger.warning("SMTP_PORT invalido. Usando %s.", DEFAULT_SMTP_PORT)
        port = DEFAULT_SMTP_PORT
    use_ssl = _env_flag("SMTP_USE_SSL", default=True)
    return host, port, use_ssl


def _html_link(url: str | None, text: str) -> str:
    safe_text = escape_html(text)
    if is_safe_http_url(url):
        return f'<a href="{escape_html(url)}">{safe_text}</a>'
    return safe_text


def build_html_body(articles: list[dict], api_data: dict) -> str:
    """
    Construye el cuerpo HTML del email con los articulos clasificados
    y datos de threat intelligence de APIs externas.
    """
    today = datetime.now().strftime("%Y-%m-%d")

    rows = ""
    if not articles:
        rows = "<p>No se encontraron items relevantes en las ultimas 24 horas.</p>"
    else:
        for article in articles:
            label = SEVERITY_LABELS.get(article.get("severity", "medium"), "[INFO]")
            summary = strip_html(article.get("ai_summary", article.get("summary", "")))
            title = article.get("title", "Sin titulo")
            source = article.get("source", "")
            source_html = (
                f'<br><small>Fuente: {escape_html(source)}</small>' if source else ""
            )
            rows += f"""
            <div style="margin-bottom:20px; border-left:4px solid #333; padding-left:12px;">
                <strong>{escape_html(label)}</strong> {_html_link(article.get("url"), title)}<br>
                <span style="color:#555;">{escape_html(summary)}</span>
                {source_html}
            </div>
            """

    top_ips_html = ""
    top_ips = api_data.get("top_abusive_ips") or []
    if top_ips:
        top_ips_html = "<h3>IPs mas reportadas (AbuseIPDB)</h3><ul>"
        for entry in top_ips:
            top_ips_html += (
                f"<li>{escape_html(entry.get('ip'))} — "
                f"Score: {escape_html(entry.get('abuse_confidence_score'))} "
                f"| Reportes: {escape_html(entry.get('total_reports'))} "
                f"| Pais: {escape_html(entry.get('country'))}</li>"
            )
        top_ips_html += "</ul>"

    pulses_html = ""
    otx_pulses = api_data.get("otx_pulses") or []
    if otx_pulses:
        pulses_html = "<h3>Pulsos recientes (AlienVault OTX)</h3><ul>"
        for pulse in otx_pulses:
            pulses_html += (
                f"<li>{_html_link(pulse.get('url'), pulse.get('name', 'Sin nombre'))} "
                f"— IOCs: {escape_html(pulse.get('ioc_count', 0))} "
                f"| Autor: {escape_html(pulse.get('author', 'Unknown'))}</li>"
            )
        pulses_html += "</ul>"

    enriched_html = ""
    enriched = api_data.get("enriched_iocs") or []
    if enriched:
        enriched_html = "<h3>IOCs enriquecidos</h3><ul>"
        for item in enriched:
            parts = [escape_html(item.get("ip"))]
            vt = item.get("virustotal") or {}
            if vt:
                parts.append(
                    f"VT: {escape_html(vt.get('verdict'))} "
                    f"({escape_html(vt.get('malicious_votes'))}/"
                    f"{escape_html(vt.get('total_engines'))})"
                )
            abuse = item.get("abuseipdb") or {}
            if abuse:
                parts.append(
                    f"AbuseIPDB: {escape_html(abuse.get('abuse_confidence_score'))}"
                )
            shodan = item.get("shodan") or {}
            if shodan:
                parts.append(f"Shodan: {escape_html(shodan.get('org'))}")
            enriched_html += f"<li>{' | '.join(parts)}</li>"
        enriched_html += "</ul>"

    return f"""
    <html><body style="font-family:Arial,sans-serif;max-width:700px;margin:auto;">
        <h2>Threat Intel Digest — {escape_html(today)}</h2>
        <hr>
        {rows}
        {top_ips_html}
        {pulses_html}
        {enriched_html}
        <hr>
        <small>Generado automaticamente por Threat Intel Digest.</small>
    </body></html>
    """


def send(articles: list[dict], api_data: dict) -> bool:
    """
    Envia el reporte por email.
    Retorna True si el envio fue exitoso, False en caso contrario.
    """
    sender = os.getenv("EMAIL_SENDER")
    password = os.getenv("EMAIL_PASSWORD")
    recipient = os.getenv("EMAIL_RECIPIENT")

    if not all([sender, password, recipient]):
        logger.error("Credenciales de email incompletas en .env.")
        return False

    today = datetime.now().strftime("%Y-%m-%d")
    subject = f"Threat Intel Digest — {today}"

    msg = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = recipient

    html_body = build_html_body(articles, api_data)
    msg.attach(MIMEText(html_body, "html", "utf-8"))

    host, port, use_ssl = _smtp_settings()

    try:
        if use_ssl:
            with smtplib.SMTP_SSL(host, port, timeout=30) as server:
                server.login(sender, password)
                server.sendmail(sender, recipient, msg.as_string())
        else:
            with smtplib.SMTP(host, port, timeout=30) as server:
                server.starttls()
                server.login(sender, password)
                server.sendmail(sender, recipient, msg.as_string())
        logger.info("Reporte enviado exitosamente por email.")
        return True

    except (smtplib.SMTPException, OSError) as e:
        logger.error(f"Error al enviar email: {e}")
        return False
