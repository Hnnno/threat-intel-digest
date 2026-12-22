"""Tests para helpers de limpieza HTML y validacion de URLs."""

from src.text_utils import escape_html, is_safe_http_url, mask_shodan_key, strip_html


def test_strip_html_removes_tags_and_unescapes_entities():
    assert strip_html("<p>Hola&nbsp;<b>mundo</b></p>") == "Hola\xa0mundo"
    assert strip_html("Tom &amp; Jerry") == "Tom & Jerry"
    assert strip_html(None) == ""


def test_escape_html_quotes():
    assert escape_html('<a href="x">') == "&lt;a href=&quot;x&quot;&gt;"


def test_is_safe_http_url():
    assert is_safe_http_url("https://example.com/a")
    assert is_safe_http_url("http://example.com")
    assert not is_safe_http_url("javascript:alert(1)")
    assert not is_safe_http_url("ftp://example.com")
    assert not is_safe_http_url("/relative")
    assert not is_safe_http_url("")


def test_mask_shodan_key():
    raw = "error https://api.shodan.io/shodan/host/1.1.1.1?key=abc123&minify=true"
    masked = mask_shodan_key(raw)
    assert "abc123" not in masked
    assert "key=***" in masked
