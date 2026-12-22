"""
rss_collector.py
Recopila articulos recientes desde feeds RSS de fuentes de ciberseguridad.
"""

from __future__ import annotations

import logging
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import feedparser
import requests
import yaml

logger = logging.getLogger(__name__)

_SRC_DIR = Path(__file__).resolve().parent.parent
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from text_utils import strip_html  # noqa: E402

CONFIG_PATH = Path(__file__).parent.parent.parent / "config" / "sources.yaml"
REQUEST_TIMEOUT = 15


def load_config() -> dict:
    with open(CONFIG_PATH, "r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def _normalize_key(value: str | None) -> str:
    if not value:
        return ""
    return " ".join(str(value).strip().lower().split())


def deduplicate_articles(articles: list[dict]) -> list[dict]:
    """Elimina duplicados entre feeds usando URL o titulo normalizado."""
    seen_urls: set[str] = set()
    seen_titles: set[str] = set()
    unique: list[dict] = []

    for article in articles:
        url_key = _normalize_key(article.get("url")).rstrip("/")
        title_key = _normalize_key(article.get("title"))

        if url_key and url_key in seen_urls:
            continue
        if title_key and title_key in seen_titles:
            continue

        if url_key:
            seen_urls.add(url_key)
        if title_key:
            seen_titles.add(title_key)
        unique.append(article)

    return unique


def fetch_feed(
    feed_url: str,
    feed_name: str,
    max_age_hours: int,
    include_undated: bool = False,
) -> list[dict]:
    """
    Descarga y parsea un feed RSS.
    Retorna una lista de articulos dentro del periodo de tiempo configurado.
    """
    try:
        response = requests.get(feed_url, timeout=REQUEST_TIMEOUT)
        response.raise_for_status()
        parsed = feedparser.parse(response.content)
    except requests.RequestException as e:
        logger.error(f"Error al descargar feed '{feed_name}': {e}")
        return []
    except Exception as e:
        logger.error(f"Error al parsear feed '{feed_name}': {e}")
        return []

    if parsed.bozo:
        logger.warning(f"Feed '{feed_name}' tiene errores de formato pero se continua.")

    cutoff = datetime.now(timezone.utc) - timedelta(hours=max_age_hours)
    articles = []

    for entry in parsed.entries:
        published = None

        if hasattr(entry, "published_parsed") and entry.published_parsed:
            published = datetime(*entry.published_parsed[:6], tzinfo=timezone.utc)
        elif hasattr(entry, "updated_parsed") and entry.updated_parsed:
            published = datetime(*entry.updated_parsed[:6], tzinfo=timezone.utc)

        if published is None:
            if not include_undated:
                logger.debug(
                    f"Feed '{feed_name}': se descarta entrada sin fecha "
                    f"'{entry.get('title', 'Sin titulo')}'."
                )
                continue
        elif published < cutoff:
            continue

        articles.append({
            "source": feed_name,
            "title": entry.get("title", "Sin titulo"),
            "url": entry.get("link", ""),
            "summary": strip_html(entry.get("summary", "")),
            "published": published.isoformat() if published else None,
        })

    logger.info(f"Feed '{feed_name}': {len(articles)} articulos recopilados.")
    return articles


def collect_all() -> list[dict]:
    """
    Recopila articulos de todos los feeds configurados en sources.yaml.
    Retorna una lista consolidada de articulos.
    """
    config = load_config()
    feeds = config.get("rss_feeds", [])
    max_age = config.get("max_age_hours", 24)
    max_items = config.get("max_items_per_feed", 10)
    include_undated = bool(config.get("include_undated", False))

    all_articles = []

    for feed in feeds:
        articles = fetch_feed(
            feed["url"],
            feed["name"],
            max_age,
            include_undated=include_undated,
        )
        all_articles.extend(articles[:max_items])

    unique_articles = deduplicate_articles(all_articles)
    logger.info(
        f"Total articulos recopilados desde RSS: {len(unique_articles)} "
        f"(antes de deduplicar: {len(all_articles)})"
    )
    return unique_articles
