"""
text_utils.py
Helpers reutilizables para limpiar HTML, escapar texto y validar URLs.
"""

from __future__ import annotations

import html
import re
from html.parser import HTMLParser
from urllib.parse import urlparse


class _HTMLTextExtractor(HTMLParser):
    """Extrae texto plano de un fragmento HTML, omitiendo script/style."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._parts: list[str] = []
        self._skip_depth = 0

    def handle_starttag(self, tag: str, attrs) -> None:
        if tag in {"script", "style"}:
            self._skip_depth += 1

    def handle_endtag(self, tag: str) -> None:
        if tag in {"script", "style"} and self._skip_depth:
            self._skip_depth -= 1

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0:
            self._parts.append(data)

    def get_text(self) -> str:
        return "".join(self._parts)


def strip_html(value: str | None) -> str:
    """
    Elimina etiquetas HTML y decodifica entidades.
    Retorna una cadena vacia si el valor es None.
    """
    if value is None:
        return ""

    raw = str(value)
    extractor = _HTMLTextExtractor()
    try:
        extractor.feed(raw)
        extractor.close()
        text = extractor.get_text()
    except Exception:
        text = re.sub(r"<[^>]+>", "", raw)

    return html.unescape(text).strip()


def escape_html(value) -> str:
    """Escapa texto para insertarlo de forma segura en HTML."""
    if value is None:
        return ""
    return html.escape(str(value), quote=True)


def is_safe_http_url(url: str | None) -> bool:
    """True si la URL usa esquema http o https y tiene host."""
    if not url or not isinstance(url, str):
        return False
    try:
        parsed = urlparse(url.strip())
    except Exception:
        return False
    return parsed.scheme in {"http", "https"} and bool(parsed.netloc)


def mask_telegram_token(text: str, bot_token: str | None = None) -> str:
    """Oculta el token del bot en URLs y mensajes de error de Telegram."""
    redacted = str(text)
    if bot_token:
        redacted = redacted.replace(bot_token, "***")
        redacted = redacted.replace(f"bot{bot_token}", "bot***")
    return re.sub(r"bot\d+:[A-Za-z0-9_-]+", "bot***", redacted)


def mask_shodan_key(text: str) -> str:
    """Oculta la API key de Shodan en URLs de error (`?key=` / `&key=`)."""
    return re.sub(r"([?&]key=)[^&\s]+", r"\1***", str(text))
