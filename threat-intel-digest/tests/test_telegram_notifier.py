"""
test_telegram_notifier.py
Tests unitarios para escape HTML, limpieza de RSS y enmascarado de token.
"""

from unittest.mock import MagicMock, patch

import requests

from src.notifiers.telegram_notifier import build_message, send, split_html_message
from src.text_utils import mask_telegram_token


def test_build_message_escapes_html_fields():
    articles = [
        {
            "title": "<script>alert(1)</script>",
            "ai_summary": "Resumen con <b>html</b> y & simbolos",
            "summary": "fallback",
            "source": "Feed <x>",
            "url": "https://example.com/?q=<tag>",
            "severity": "critical",
        }
    ]
    api_data = {
        "top_abusive_ips": [],
        "otx_pulses": [
            {
                "name": "Pulse <evil>",
                "url": "https://otx.alienvault.com/pulse/abc",
                "ioc_count": 2,
                "author": "a&b",
            }
        ],
    }

    message = build_message(articles, api_data)
    assert "<script>" not in message
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in message
    assert "<b>html</b>" not in message
    assert "Feed &lt;x&gt;" in message
    assert "Pulse &lt;evil&gt;" in message
    assert "a&amp;b" in message
    assert 'href="https://example.com/?q=&lt;tag&gt;"' in message


def test_build_message_strips_rss_html_from_summary():
    articles = [
        {
            "title": "Nota",
            "summary": "<p>Texto <em>limpio</em> del feed</p>",
            "url": "https://example.com/a",
            "severity": "high",
        }
    ]
    message = build_message(articles, {})
    assert "<p>" not in message
    assert "<em>" not in message
    assert "Texto limpio del feed" in message


def test_html_link_treats_none_as_empty():
    from src.notifiers.telegram_notifier import _html_link

    rendered = _html_link("https://example.com", None)
    assert rendered == '<a href="https://example.com"></a>'
    assert "None" not in rendered


def test_build_message_rejects_unsafe_urls():
    articles = [
        {
            "title": "Click me",
            "summary": "x",
            "url": "javascript:alert(1)",
            "severity": "medium",
        }
    ]
    api_data = {
        "otx_pulses": [
            {"name": "Bad pulse", "url": "javascript:alert(1)", "ioc_count": 0, "author": "x"}
        ]
    }
    message = build_message(articles, api_data)
    assert "javascript:" not in message
    assert "<a href=" not in message
    assert "Click me" in message


def test_split_html_message_keeps_anchor_closed_across_newline():
    title = "Line one\nLine two with a long continuation"
    message = (
        ("padding text\n" * 8)
        + f'<a href="https://example.com/path">{title}</a>'
        + ("\nmore text" * 20)
    )
    chunks = split_html_message(message, limit=80)
    assert len(chunks) > 1
    for chunk in chunks:
        assert chunk.count("<a ") == chunk.count("</a>")
        assert chunk.count("<") == chunk.count(">")


def test_split_html_message_does_not_break_tags_or_entities():
    link = '<a href="https://example.com/very/long/path">Title &amp; more</a>'
    message = ("linea segura\n" * 200) + link + ("\notra linea" * 200)
    chunks = split_html_message(message, limit=120)
    assert len(chunks) > 1
    assert all(len(chunk) <= 120 for chunk in chunks)
    joined = "\n".join(chunks)
    assert "<a href=" in joined
    for chunk in chunks:
        assert chunk.count("<") == chunk.count(">")
        assert not chunk.endswith("&")
        assert not chunk.endswith("&am")
        if "<a " in chunk:
            assert "</a>" in chunk


def test_mask_telegram_token():
    token = "123456:ABC-DEF_secret"
    raw = f"HTTPSConnectionPool: https://api.telegram.org/bot{token}/sendMessage"
    masked = mask_telegram_token(raw, token)
    assert token not in masked
    assert "bot***" in masked


@patch.dict(
    "os.environ",
    {"TELEGRAM_BOT_TOKEN": "123456:ABC-DEF_secret", "TELEGRAM_CHAT_ID": "42"},
)
@patch("src.notifiers.telegram_notifier.requests.post")
def test_send_logs_error_without_bot_token(mock_post, caplog):
    token = "123456:ABC-DEF_secret"
    mock_post.side_effect = requests.RequestException(
        f"Failed POST https://api.telegram.org/bot{token}/sendMessage"
    )
    with caplog.at_level("ERROR"):
        ok = send([], {})
    assert ok is False
    assert token not in caplog.text
    assert "bot***" in caplog.text


@patch.dict(
    "os.environ",
    {"TELEGRAM_BOT_TOKEN": "123456:ABC-DEF_secret", "TELEGRAM_CHAT_ID": "42"},
)
@patch("src.notifiers.telegram_notifier.requests.post")
def test_send_success(mock_post):
    mock_post.return_value = MagicMock(raise_for_status=MagicMock())
    assert send([], {}) is True
    payload = mock_post.call_args.kwargs["json"]
    assert payload["parse_mode"] == "HTML"
