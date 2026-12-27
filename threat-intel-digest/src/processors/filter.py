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
KEYWORD_LEVELS = ("critical", "high", "medium")


def _empty_keywords() -> dict[str, list[str]]:
    """Estructura vacia de keywords por nivel conocido."""
    return {level: [] for level in KEYWORD_LEVELS}


def _text_or_empty(value) -> str:
    """Convierte None a cadena vacia para no inyectar el literal 'None'."""
    if value is None:
        return ""
    return str(value)


def _log(enabled: bool, level: int, message: str) -> None:
    if enabled:
        logger.log(level, message)


def normalize_keywords(raw, *, log_issues: bool = True) -> dict[str, list[str]]:
    """
    Normaliza la seccion keywords de sources.yaml.

    Acepta niveles nulos, un string suelto o listas mixtas; descarta items
    invalidos y niveles desconocidos. Si no queda ninguna keyword valida,
    retorna listas vacias para clasificar todo como low.
    """
    normalized = _empty_keywords()

    if raw is None:
        _log(
            log_issues,
            logging.ERROR,
            "La seccion 'keywords' falta o es null. Se clasificara todo como low.",
        )
        return normalized

    if not isinstance(raw, dict):
        _log(
            log_issues,
            logging.ERROR,
            "La seccion 'keywords' debe ser un mapa de niveles "
            f"(critical/high/medium); se recibio {type(raw).__name__}. "
            "Se clasificara todo como low.",
        )
        return normalized

    for level, value in raw.items():
        if level not in KEYWORD_LEVELS:
            _log(
                log_issues,
                logging.WARNING,
                f"Nivel de keywords desconocido '{level}'; se ignora.",
            )
            continue

        if value is None:
            _log(
                log_issues,
                logging.WARNING,
                f"El nivel '{level}' esta vacio (null); se trata como lista vacia.",
            )
            items = []
        elif isinstance(value, str):
            _log(
                log_issues,
                logging.WARNING,
                f"El nivel '{level}' es un string; se trata como lista de un elemento.",
            )
            items = [value]
        elif isinstance(value, list):
            items = value
        else:
            _log(
                log_issues,
                logging.WARNING,
                f"El nivel '{level}' tiene un tipo invalido "
                f"({type(value).__name__}); se trata como lista vacia.",
            )
            items = []

        cleaned: list[str] = []
        for item in items:
            if not isinstance(item, str):
                _log(
                    log_issues,
                    logging.WARNING,
                    f"Se descarta keyword no textual en '{level}': {item!r}.",
                )
                continue
            stripped = item.strip()
            if not stripped:
                _log(
                    log_issues,
                    logging.WARNING,
                    f"Se descarta keyword vacia en '{level}'.",
                )
                continue
            cleaned.append(stripped)
        normalized[level] = cleaned

    if not any(normalized[level] for level in KEYWORD_LEVELS):
        _log(
            log_issues,
            logging.ERROR,
            "No hay keywords validas en la configuracion. "
            "Se clasificara todo como low.",
        )

    return normalized


def load_keywords() -> dict:
    """Carga y normaliza las keywords desde config/sources.yaml."""
    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            config = yaml.safe_load(f)
    except FileNotFoundError:
        logger.error(
            f"No se encontro el archivo de configuracion {CONFIG_PATH}. "
            "Se clasificara todo como low."
        )
        return _empty_keywords()
    except (OSError, yaml.YAMLError) as exc:
        logger.error(
            f"No se pudo leer la configuracion de keywords ({CONFIG_PATH}): {exc}. "
            "Se clasificara todo como low."
        )
        return _empty_keywords()

    if not config:
        logger.error(
            f"El archivo de configuracion {CONFIG_PATH} esta vacio. "
            "Se clasificara todo como low."
        )
        return _empty_keywords()

    if not isinstance(config, dict):
        logger.error(
            f"El archivo de configuracion {CONFIG_PATH} no es un mapa YAML. "
            "Se clasificara todo como low."
        )
        return _empty_keywords()

    return normalize_keywords(config.get("keywords"))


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
    # load_keywords ya registra las correcciones; aqui solo se evita un crash.
    keywords = normalize_keywords(keywords, log_issues=False)
    text = f"{_text_or_empty(article.get('title'))} {_text_or_empty(article.get('summary'))}"

    for level in KEYWORD_LEVELS:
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
