"""
dashboard.py
Dashboard web opcional para visualizar el reporte de threat intelligence
en el navegador. Sirve el ultimo reporte generado en formato HTML.

Uso:
    python src/dashboard.py
    Luego abri http://127.0.0.1:5000 en tu navegador.

Requiere:
    pip install flask
"""

from __future__ import annotations

import json
import logging
import os
import sys
import tempfile
from datetime import datetime
from pathlib import Path

from dotenv import load_dotenv
from flask import Flask, jsonify, render_template_string, request

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = Path(__file__).resolve().parent
load_dotenv(PROJECT_ROOT / ".env")

if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from collectors import api_collector, rss_collector  # noqa: E402
from processors import filter as article_filter  # noqa: E402
from processors import summarizer  # noqa: E402

app = Flask(__name__)
logger = logging.getLogger(__name__)

CACHE_PATH = PROJECT_ROOT / "cache" / "last_report.json"

DASHBOARD_HTML = """
<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Threat Intel Digest — Dashboard</title>
    <style>
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            font-family: 'Courier New', monospace;
            background: #0d1117;
            color: #c9d1d9;
            padding: 2rem;
        }
        header {
            border-bottom: 1px solid #30363d;
            padding-bottom: 1rem;
            margin-bottom: 2rem;
        }
        header h1 { font-size: 1.4rem; color: #58a6ff; letter-spacing: 2px; }
        header p  { font-size: 0.8rem; color: #8b949e; margin-top: 4px; }
        .grid {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 1.5rem;
        }
        @media (max-width: 768px) { .grid { grid-template-columns: 1fr; } }
        .panel {
            background: #161b22;
            border: 1px solid #30363d;
            border-radius: 6px;
            padding: 1.2rem;
        }
        .panel h2 {
            font-size: 0.75rem;
            text-transform: uppercase;
            letter-spacing: 2px;
            color: #8b949e;
            margin-bottom: 1rem;
            border-bottom: 1px solid #21262d;
            padding-bottom: 0.5rem;
        }
        .article {
            border-left: 3px solid #30363d;
            padding: 0.6rem 0.8rem;
            margin-bottom: 0.8rem;
        }
        .article.critical { border-color: #f85149; }
        .article.high     { border-color: #e3b341; }
        .article.medium   { border-color: #388bfd; }
        .badge {
            display: inline-block;
            font-size: 0.65rem;
            padding: 2px 6px;
            border-radius: 3px;
            font-weight: bold;
            margin-bottom: 4px;
            text-transform: uppercase;
        }
        .badge.critical { background: #3d1a1a; color: #f85149; }
        .badge.high     { background: #2d2207; color: #e3b341; }
        .badge.medium   { background: #0d2045; color: #388bfd; }
        .article a {
            color: #c9d1d9;
            text-decoration: none;
            font-size: 0.85rem;
            font-weight: bold;
            display: block;
            margin-bottom: 4px;
        }
        .article a:hover { color: #58a6ff; }
        .article p { font-size: 0.78rem; color: #8b949e; line-height: 1.5; }
        .ip-row {
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 0.5rem 0;
            border-bottom: 1px solid #21262d;
            font-size: 0.8rem;
        }
        .ip-row:last-child { border-bottom: none; }
        .ip-addr { color: #f85149; }
        .ip-meta { color: #8b949e; font-size: 0.72rem; text-align: right; }
        .pulse-row {
            padding: 0.5rem 0;
            border-bottom: 1px solid #21262d;
            font-size: 0.8rem;
        }
        .pulse-row:last-child { border-bottom: none; }
        .pulse-row a { color: #58a6ff; text-decoration: none; }
        .pulse-row a:hover { text-decoration: underline; }
        .pulse-meta { color: #8b949e; font-size: 0.72rem; margin-top: 2px; }
        .stat-bar {
            display: flex;
            gap: 1.5rem;
            margin-bottom: 2rem;
        }
        .stat {
            background: #161b22;
            border: 1px solid #30363d;
            border-radius: 6px;
            padding: 1rem 1.5rem;
            flex: 1;
            text-align: center;
        }
        .stat .value { font-size: 2rem; color: #58a6ff; font-weight: bold; }
        .stat .label { font-size: 0.7rem; color: #8b949e; text-transform: uppercase; letter-spacing: 1px; }
        .refresh-btn {
            background: #21262d;
            color: #c9d1d9;
            border: 1px solid #30363d;
            padding: 6px 14px;
            border-radius: 4px;
            cursor: pointer;
            font-family: inherit;
            font-size: 0.8rem;
            float: right;
        }
        .refresh-btn:hover { background: #30363d; }
        .refresh-btn:disabled { opacity: 0.6; cursor: wait; }
        .empty { color: #8b949e; font-size: 0.8rem; font-style: italic; }
        .full-width { grid-column: 1 / -1; }
        .error-banner {
            display: none;
            background: #3d1a1a;
            color: #f85149;
            border: 1px solid #f85149;
            border-radius: 4px;
            padding: 0.6rem 0.8rem;
            margin-bottom: 1rem;
            font-size: 0.8rem;
        }
    </style>
</head>
<body>
    <header>
        <h1>THREAT INTEL DIGEST</h1>
        <p>Ultima actualizacion: <span id="last-update">Cargando...</span></p>
        <button class="refresh-btn" id="refresh-btn" type="button">Actualizar</button>
    </header>

    <div class="error-banner" id="error-banner"></div>
    <div class="stat-bar" id="stats"></div>
    <div class="grid" id="content"></div>

    <script>
        const ALLOWED_SEVERITIES = ['critical', 'high', 'medium'];

        function showError(message) {
            const banner = document.getElementById('error-banner');
            banner.textContent = message;
            banner.style.display = 'block';
        }

        function clearError() {
            const banner = document.getElementById('error-banner');
            banner.textContent = '';
            banner.style.display = 'none';
        }

        function isSafeHttpUrl(url) {
            if (!url || typeof url !== 'string') return false;
            try {
                const parsed = new URL(url);
                return parsed.protocol === 'http:' || parsed.protocol === 'https:';
            } catch (err) {
                return false;
            }
        }

        function safeSeverity(severity) {
            return ALLOWED_SEVERITIES.includes(severity) ? severity : 'medium';
        }

        function makeEl(tag, className, text) {
            const node = document.createElement(tag);
            if (className) node.className = className;
            if (text !== undefined && text !== null) node.textContent = String(text);
            return node;
        }

        function makeSafeLink(url, text) {
            if (isSafeHttpUrl(url)) {
                const link = document.createElement('a');
                link.href = url;
                link.target = '_blank';
                link.rel = 'noopener noreferrer';
                link.textContent = text || url;
                return link;
            }
            return makeEl('span', null, text || '');
        }

        function renderStats(articles, ips, pulses) {
            const stats = document.getElementById('stats');
            stats.replaceChildren();
            const counts = [
                [articles.filter(a => a.severity === 'critical').length, 'Criticos'],
                [articles.filter(a => a.severity === 'high').length, 'Altos'],
                [articles.filter(a => a.severity === 'medium').length, 'Medios'],
                [ips.length, 'IPs abusivas'],
                [pulses.length, 'Pulsos OTX'],
            ];
            counts.forEach(([value, label]) => {
                const card = makeEl('div', 'stat');
                card.appendChild(makeEl('div', 'value', value));
                card.appendChild(makeEl('div', 'label', label));
                stats.appendChild(card);
            });
        }

        function renderArticles(articles) {
            const panel = makeEl('div', 'panel full-width');
            panel.appendChild(makeEl('h2', null, 'Articulos por severidad'));
            if (!articles.length) {
                panel.appendChild(makeEl('p', 'empty', 'No se encontraron articulos relevantes.'));
                return panel;
            }
            articles.forEach(article => {
                const severity = safeSeverity(article.severity);
                const card = makeEl('div', 'article ' + severity);
                card.appendChild(makeEl('span', 'badge ' + severity, severity));
                card.appendChild(makeSafeLink(article.url, article.title || 'Sin titulo'));
                card.appendChild(makeEl('p', null, article.ai_summary || article.summary || ''));
                panel.appendChild(card);
            });
            return panel;
        }

        function renderIps(ips) {
            const panel = makeEl('div', 'panel');
            panel.appendChild(makeEl('h2', null, 'IPs mas reportadas — AbuseIPDB'));
            if (!ips.length) {
                panel.appendChild(makeEl('p', 'empty', 'No hay datos de AbuseIPDB.'));
                return panel;
            }
            ips.forEach(ip => {
                const row = makeEl('div', 'ip-row');
                row.appendChild(makeEl('span', 'ip-addr', ip.ip || ''));
                const meta = 'Score: ' + (ip.abuse_confidence_score ?? '') +
                    ' | ' + (ip.country || '') +
                    ' | ' + (ip.total_reports ?? '') + ' reportes';
                row.appendChild(makeEl('span', 'ip-meta', meta));
                panel.appendChild(row);
            });
            return panel;
        }

        function renderPulses(pulses) {
            const panel = makeEl('div', 'panel');
            panel.appendChild(makeEl('h2', null, 'Campanas recientes — AlienVault OTX'));
            if (!pulses.length) {
                panel.appendChild(makeEl('p', 'empty', 'No hay datos de AlienVault OTX.'));
                return panel;
            }
            pulses.forEach(pulse => {
                const row = makeEl('div', 'pulse-row');
                row.appendChild(makeSafeLink(pulse.url, pulse.name || 'Sin nombre'));
                const meta = 'IOCs: ' + (pulse.ioc_count ?? 0) + ' | Autor: ' + (pulse.author || '');
                row.appendChild(makeEl('div', 'pulse-meta', meta));
                panel.appendChild(row);
            });
            return panel;
        }

        async function loadData() {
            clearError();
            try {
                const res = await fetch('/api/report');
                if (!res.ok) {
                    showError('No se pudo cargar el reporte.');
                    return;
                }
                const data = await res.json();
                document.getElementById('last-update').textContent = data.generated_at || 'Desconocido';

                const articles = data.articles || [];
                const ips = data.top_abusive_ips || [];
                const pulses = data.otx_pulses || [];

                renderStats(articles, ips, pulses);

                const content = document.getElementById('content');
                content.replaceChildren(
                    renderArticles(articles),
                    renderIps(ips),
                    renderPulses(pulses)
                );
            } catch (err) {
                showError('Error de red al cargar el reporte.');
            }
        }

        function refreshHeaders(token) {
            const headers = {};
            if (token) headers['Authorization'] = 'Bearer ' + token;
            return headers;
        }

        async function postRefresh(token) {
            return fetch('/api/refresh', {
                method: 'POST',
                headers: refreshHeaders(token),
            });
        }

        async function refreshData() {
            const btn = document.getElementById('refresh-btn');
            btn.disabled = true;
            clearError();
            try {
                let token = sessionStorage.getItem('dashboardRefreshToken') || '';
                let res = await postRefresh(token);
                if (res.status === 401) {
                    token = window.prompt('Token de actualizacion del dashboard') || '';
                    if (!token) {
                        showError('No autorizado para actualizar el reporte.');
                        return;
                    }
                    sessionStorage.setItem('dashboardRefreshToken', token);
                    res = await postRefresh(token);
                }
                if (res.status === 401) {
                    sessionStorage.removeItem('dashboardRefreshToken');
                    showError('No autorizado para actualizar el reporte.');
                    return;
                }
                if (!res.ok) {
                    showError('No se pudo actualizar el reporte.');
                    return;
                }
                await loadData();
            } catch (err) {
                showError('Error de red al actualizar el reporte.');
            } finally {
                btn.disabled = false;
            }
        }

        document.getElementById('refresh-btn').addEventListener('click', refreshData);
        loadData();
    </script>
</body>
</html>
"""


def _atomic_write_json(path: Path, data: dict) -> None:
    """Escribe JSON de forma atomica usando un temporal en el mismo directorio."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=path.parent,
        prefix=".last_report.",
        suffix=".tmp",
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, ensure_ascii=False, indent=2)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def generate_report() -> dict:
    """
    Ejecuta el pipeline y guarda el resultado en cache.
    Retorna el reporte como diccionario.
    """
    rss_articles = rss_collector.collect_all()
    api_data = api_collector.collect_all(rss_articles)
    relevant = article_filter.filter_and_classify(rss_articles)
    summarized = summarizer.summarize_all(relevant)

    report = {
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "articles": summarized,
        "top_abusive_ips": api_data.get("top_abusive_ips", []),
        "otx_pulses": api_data.get("otx_pulses", []),
        "enriched_iocs": api_data.get("enriched_iocs", []),
    }

    _atomic_write_json(CACHE_PATH, report)
    return report


def load_cached_report() -> dict:
    """
    Carga el ultimo reporte desde cache si existe.
    Si no existe o esta corrupto, genera uno nuevo.
    """
    if CACHE_PATH.exists():
        try:
            with open(CACHE_PATH, encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                return data
            logger.warning("Cache con formato inesperado. Regenerando reporte.")
        except (json.JSONDecodeError, UnicodeDecodeError, OSError) as e:
            logger.warning("Cache corrupta o ilegible (%s). Regenerando reporte.", e)
    return generate_report()


def _refresh_authorized() -> bool:
    expected = os.getenv("DASHBOARD_REFRESH_TOKEN")
    if not expected:
        return True

    auth_header = request.headers.get("Authorization", "")
    api_token = request.headers.get("X-API-Token", "")
    if auth_header.startswith("Bearer ") and auth_header[7:] == expected:
        return True
    if api_token == expected:
        return True
    return False


@app.route("/")
def index():
    return render_template_string(DASHBOARD_HTML)


@app.route("/api/report")
def api_report():
    return jsonify(load_cached_report())


@app.route("/api/refresh", methods=["POST"])
def api_refresh():
    if not _refresh_authorized():
        return jsonify({"status": "error", "message": "unauthorized"}), 401
    report = generate_report()
    return jsonify({"status": "ok", "generated_at": report["generated_at"]})


def main() -> None:
    host = os.getenv("DASHBOARD_HOST", "127.0.0.1")
    port = int(os.getenv("DASHBOARD_PORT", "5000"))
    logger.info(f"Dashboard disponible en http://{host}:{port}")
    app.run(host=host, port=port, debug=False)


if __name__ == "__main__":
    main()
