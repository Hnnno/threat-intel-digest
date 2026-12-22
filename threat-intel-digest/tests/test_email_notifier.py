"""
test_email_notifier.py
Tests unitarios para escape HTML, esquemas de URL y manejo de OSError.
"""

from unittest.mock import MagicMock, patch

from src.notifiers.email_notifier import build_html_body, send


def test_build_html_body_escapes_content():
    articles = [
        {
            "title": "<img src=x onerror=alert(1)>",
            "ai_summary": "Hola <b>mundo</b> & cia",
            "source": "Fuente <x>",
            "url": "https://example.com/?a=1&b=2",
            "severity": "high",
        }
    ]
    html = build_html_body(articles, {"top_abusive_ips": [], "otx_pulses": []})
    assert "<img src=x" not in html
    assert "&lt;img src=x onerror=alert(1)&gt;" in html
    assert "<b>mundo</b>" not in html
    assert "Hola mundo &amp; cia" in html
    assert "Fuente &lt;x&gt;" in html
    assert 'href="https://example.com/?a=1&amp;b=2"' in html


def test_build_html_body_rejects_unsafe_url_schemes():
    articles = [
        {
            "title": "Unsafe",
            "summary": "x",
            "url": "javascript:alert(1)",
            "severity": "medium",
        }
    ]
    html = build_html_body(
        articles,
        {
            "otx_pulses": [
                {
                    "name": "Pulse",
                    "url": "ftp://example.com/pulse",
                    "ioc_count": 1,
                    "author": "analyst",
                }
            ]
        },
    )
    assert "javascript:" not in html
    assert "ftp://" not in html
    assert "<a href=" not in html
    assert "Unsafe" in html
    assert "Pulse" in html


def test_build_html_body_includes_otx_pulses():
    html = build_html_body(
        [],
        {
            "otx_pulses": [
                {
                    "name": "Campaign X",
                    "url": "https://otx.alienvault.com/pulse/1",
                    "ioc_count": 4,
                    "author": "otx",
                }
            ]
        },
    )
    assert "Campaign X" in html
    assert "AlienVault OTX" in html


@patch.dict(
    "os.environ",
    {
        "EMAIL_SENDER": "from@example.com",
        "EMAIL_PASSWORD": "secret",
        "EMAIL_RECIPIENT": "to@example.com",
        "SMTP_HOST": "smtp.example.com",
        "SMTP_PORT": "465",
        "SMTP_USE_SSL": "true",
    },
)
@patch("src.notifiers.email_notifier.smtplib.SMTP_SSL")
def test_send_handles_oserror(mock_smtp):
    mock_smtp.side_effect = OSError("network down")
    assert send([], {}) is False
    mock_smtp.assert_called_once()
    assert mock_smtp.call_args.kwargs.get("timeout") == 30 or mock_smtp.call_args[1].get("timeout") == 30


@patch.dict(
    "os.environ",
    {
        "EMAIL_SENDER": "from@example.com",
        "EMAIL_PASSWORD": "secret",
        "EMAIL_RECIPIENT": "to@example.com",
    },
)
@patch("src.notifiers.email_notifier.smtplib.SMTP_SSL")
def test_send_uses_gmail_defaults_and_timeout(mock_smtp):
    server = MagicMock()
    mock_smtp.return_value.__enter__.return_value = server
    mock_smtp.return_value.__exit__.return_value = False
    assert send([], {}) is True
    mock_smtp.assert_called_once_with("smtp.gmail.com", 465, timeout=30)
