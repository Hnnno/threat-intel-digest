"""
test_dashboard.py
Tests unitarios para XSS, POST /api/refresh y cache corrupta.
"""

import json
from unittest.mock import patch

from src import dashboard

XSS_PAYLOAD = '<img src=x onerror=alert(1)>'


def test_dashboard_html_does_not_interpolate_untrusted_data():
    html = dashboard.DASHBOARD_HTML
    assert "createElement" in html
    assert "textContent" in html
    assert 'rel = \'noopener noreferrer\'' in html or 'rel="noopener noreferrer"' in html
    assert 'href="${a.url}"' not in html
    assert "${a.title}" not in html
    assert "innerHTML" not in html
    assert "javascript:" not in html


def test_dashboard_refresh_button_uses_post():
    html = dashboard.DASHBOARD_HTML
    assert "method: 'POST'" in html
    assert "/api/refresh" in html
    assert "res.status === 401" in html
    assert "window.prompt" in html
    assert "DASHBOARD_REFRESH_TOKEN" not in html


def test_get_refresh_is_not_allowed():
    client = dashboard.app.test_client()
    response = client.get("/api/refresh")
    assert response.status_code == 405


@patch("src.dashboard.generate_report")
def test_post_refresh_without_token(mock_generate):
    mock_generate.return_value = {"generated_at": "2026-12-22 12:00:00"}
    client = dashboard.app.test_client()
    with patch.dict("os.environ", {}, clear=False):
        # Ensure optional token is disabled for this case.
        with patch.dict("os.environ", {"DASHBOARD_REFRESH_TOKEN": ""}):
            response = client.post("/api/refresh")
    assert response.status_code == 200
    assert response.get_json()["status"] == "ok"
    mock_generate.assert_called_once()


@patch("src.dashboard.generate_report")
def test_post_refresh_requires_token_when_configured(mock_generate):
    mock_generate.return_value = {"generated_at": "2026-12-22 12:00:00"}
    client = dashboard.app.test_client()
    with patch.dict("os.environ", {"DASHBOARD_REFRESH_TOKEN": "secret-token"}):
        unauthorized = client.post("/api/refresh")
        bearer = client.post(
            "/api/refresh",
            headers={"Authorization": "Bearer secret-token"},
        )
        header = client.post(
            "/api/refresh",
            headers={"X-API-Token": "secret-token"},
        )
    assert unauthorized.status_code == 401
    assert bearer.status_code == 200
    assert header.status_code == 200
    assert mock_generate.call_count == 2


def test_load_cached_report_regenerates_corrupt_cache(tmp_path, monkeypatch):
    cache_path = tmp_path / "last_report.json"
    cache_path.write_text("{not-json", encoding="utf-8")
    monkeypatch.setattr(dashboard, "CACHE_PATH", cache_path)

    regenerated = {
        "generated_at": "now",
        "articles": [{"title": XSS_PAYLOAD}],
        "top_abusive_ips": [],
        "otx_pulses": [],
    }
    monkeypatch.setattr(dashboard, "generate_report", lambda: regenerated)

    result = dashboard.load_cached_report()
    assert result["generated_at"] == "now"


def test_load_cached_report_regenerates_non_utf8_cache(tmp_path, monkeypatch):
    cache_path = tmp_path / "last_report.json"
    cache_path.write_bytes(b"\xff\xfe not utf-8")
    monkeypatch.setattr(dashboard, "CACHE_PATH", cache_path)
    monkeypatch.setattr(
        dashboard,
        "generate_report",
        lambda: {"generated_at": "rebuilt", "articles": []},
    )
    result = dashboard.load_cached_report()
    assert result["generated_at"] == "rebuilt"


def test_api_report_returns_cached_json(tmp_path, monkeypatch):
    cache_path = tmp_path / "last_report.json"
    payload = {
        "generated_at": "now",
        "articles": [{"title": XSS_PAYLOAD, "url": "javascript:alert(1)"}],
        "top_abusive_ips": [],
        "otx_pulses": [],
    }
    cache_path.write_text(json.dumps(payload), encoding="utf-8")
    monkeypatch.setattr(dashboard, "CACHE_PATH", cache_path)

    client = dashboard.app.test_client()
    response = client.get("/api/report")
    assert response.status_code == 200
    data = response.get_json()
    assert data["articles"][0]["title"] == XSS_PAYLOAD


def test_atomic_write_json(tmp_path):
    target = tmp_path / "last_report.json"
    dashboard._atomic_write_json(target, {"ok": True})
    assert json.loads(target.read_text(encoding="utf-8")) == {"ok": True}
    leftovers = list(tmp_path.glob("*.tmp"))
    assert leftovers == []
