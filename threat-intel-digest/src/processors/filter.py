"""
filter.py
Filtra y clasifica articulos por nivel de severidad
usando las palabras clave definidas en sources.yaml.
"""

import logging
import re
from pathlib import Path

import yaml

logger = logging.getLogger(__name__)

CONFIG_PATH = Path(__file__).parent.parent.parent / "config" / "sources.yaml"

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def load_keywords() -> dict:
    with open(CONFIG_PATH, "r", encoding="utf-8") as f:
        config = yaml.safe_load(f) or {}
    return config.get("keywords", {})


def _inflected_forms(word: str) -> set[str]:
    """Genera plurales y formas verbales simples sin perder limites de palabra."""
    forms = {word}
    lower = word.lower()
    if lower.endswith("y") and len(word) > 1 and lower[-2] not in "aeiou":
        forms.add(word[:-1] + "ies")
        forms.add(word[:-1] + "ied")
    elif lower.endswith(("s", "x", "z", "ch", "sh")):
        forms.add(word + "es")
        forms.add(word + "ed")
    elif lower.endswith("e"):
        forms.add(word + "s")
        forms.add(word + "d")
    else:
        forms.add(word + "s")
        forms.add(word + "ed")
    return forms


def _keyword_forms(keyword: str) -> list[str]:
    cleaned = keyword.strip()
    if not cleaned:
        return []
    if " " not in cleaned:
        return sorted(_inflected_forms(cleaned))
    head, tail = cleaned.rsplit(" ", 1)
    return [f"{head} {form}" for form in sorted(_inflected_forms(tail))]


def _keyword_matches(keyword: str, text: str) -> bool:
    """Busca la keyword con limites de palabra para evitar falsos positivos."""
    for form in _keyword_forms(keyword):
        pattern = rf"\b{re.escape(form)}\b"
        if re.search(pattern, text, re.IGNORECASE):
            return True
    return False


def classify_article(article: dict, keywords: dict) -> str:
    """
    Asigna un nivel de severidad a un articulo basandose en palabras clave
    encontradas en el titulo o resumen.
    Retorna: 'critical', 'high', 'medium' o 'low'.
    """
    text = f"{article.get('title', '')} {article.get('summary', '')}"

    for level in ["critical", "high", "medium"]:
        for kw in keywords.get(level, []):
            if _keyword_matches(kw, text):
                return level

    return "low"


def filter_and_classify(articles: list[dict]) -> list[dict]:
    """
    Recibe la lista de articulos crudos y retorna solo los relevantes
    (severidad critical, high o medium), ordenados por severidad.
    """
    keywords = load_keywords()
    classified = []

    for article in articles:
        severity = classify_article(article, keywords)
        if severity == "low":
            continue
        article["severity"] = severity
        classified.append(article)

    classified.sort(key=lambda a: SEVERITY_ORDER.get(a["severity"], 99))

    logger.info(f"Articulos relevantes tras filtrado: {len(classified)} / {len(articles)}")
    return classified
