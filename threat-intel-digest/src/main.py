"""
main.py
Orquestador principal de Threat Intel Digest.

Uso:
    python src/main.py               # Ejecuta una vez inmediatamente
    python src/main.py --scheduled   # Ejecuta diariamente a la hora en SCHEDULE_TIME
"""

from __future__ import annotations

import argparse
import logging
import os
import re
import sys
import time
from pathlib import Path

import schedule
from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = Path(__file__).resolve().parent
load_dotenv(PROJECT_ROOT / ".env")

if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from collectors import api_collector, rss_collector  # noqa: E402
from notifiers import email_notifier, telegram_notifier  # noqa: E402
from processors import filter as article_filter  # noqa: E402
from processors import summarizer  # noqa: E402

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)

logger = logging.getLogger(__name__)

SCHEDULE_TIME_RE = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")


def validate_schedule_time(value: str | None) -> str:
    """Valida que SCHEDULE_TIME tenga formato HH:MM (00:00-23:59)."""
    candidate = (value or "").strip()
    if not SCHEDULE_TIME_RE.fullmatch(candidate):
        raise ValueError(
            f"SCHEDULE_TIME invalido: '{value}'. Usa el formato HH:MM (00:00-23:59)."
        )
    return candidate


def run_pipeline() -> bool:
    """
    Ejecuta el pipeline completo:
    1. Recopila articulos desde RSS
    2. Obtiene datos de APIs de threat intel
    3. Filtra y clasifica por severidad
    4. Resume con IA
    5. Envia el reporte por el notificador configurado

    Retorna True si termino bien, False si hubo un error.
    """
    logger.info("Iniciando pipeline de Threat Intel Digest...")

    try:
        rss_articles = rss_collector.collect_all()
        api_data = api_collector.collect_all(rss_articles)

        relevant_articles = article_filter.filter_and_classify(rss_articles)
        summarized_articles = summarizer.summarize_all(relevant_articles)

        notifier = os.getenv("NOTIFIER", "telegram").strip().lower()

        if notifier == "telegram":
            success = telegram_notifier.send(summarized_articles, api_data)
        elif notifier == "email":
            success = email_notifier.send(summarized_articles, api_data)
        elif notifier == "ambos":
            t_ok = telegram_notifier.send(summarized_articles, api_data)
            e_ok = email_notifier.send(summarized_articles, api_data)
            success = t_ok and e_ok
        else:
            logger.error(
                f"Notificador no reconocido: '{notifier}'. Usa: telegram, email, ambos."
            )
            success = False

        if success:
            logger.info("Pipeline completado exitosamente.")
        else:
            logger.error("El pipeline finalizo con errores en la notificacion.")
        return success

    except Exception:
        logger.exception("El pipeline fallo con una excepcion no controlada.")
        return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Threat Intel Digest")
    parser.add_argument(
        "--scheduled",
        action="store_true",
        help="Ejecuta el pipeline diariamente a la hora definida en SCHEDULE_TIME",
    )
    args = parser.parse_args(argv)

    if args.scheduled:
        try:
            schedule_time = validate_schedule_time(os.getenv("SCHEDULE_TIME", "08:00"))
        except ValueError as e:
            logger.error(str(e))
            return 1

        logger.info(f"Modo programado activado. Ejecucion diaria a las {schedule_time}.")
        schedule.every().day.at(schedule_time).do(run_pipeline)

        # Primera ejecucion inmediata al arrancar. Un fallo no detiene el loop.
        run_pipeline()

        while True:
            schedule.run_pending()
            time.sleep(60)
    else:
        success = run_pipeline()
        return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
