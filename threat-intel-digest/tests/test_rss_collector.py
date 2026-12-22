"""
test_rss_collector.py
Tests unitarios para el modulo rss_collector.
"""

from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

from src.collectors.rss_collector import collect_all, deduplicate_articles, fetch_feed


def _recent_published_parsed():
    now = datetime.now(timezone.utc)
    return (now.year, now.month, now.day, now.hour, now.minute, now.second, 0, 0, 0)


def _make_entry(**overrides):
    entry = MagicMock()
    entry.title = overrides.get("title", "Critical RCE vulnerability found in Apache")
    entry.link = overrides.get("link", "https://example.com/article")
    entry.summary = overrides.get(
        "summary",
        "A critical remote code execution vulnerability was discovered.",
    )
    entry.published_parsed = overrides.get("published_parsed", _recent_published_parsed())
    entry.updated_parsed = overrides.get("updated_parsed", None)
    values = {
        "title": entry.title,
        "link": entry.link,
        "summary": entry.summary,
    }
    entry.get = lambda key, default="": values.get(key, default)
    return entry


def _mock_response(content=b"<rss></rss>"):
    response = MagicMock()
    response.content = content
    response.raise_for_status = MagicMock()
    return response


@patch("src.collectors.rss_collector.feedparser.parse")
@patch("src.collectors.rss_collector.requests.get")
def test_fetch_feed_returns_articles(mock_get, mock_parse):
    mock_get.return_value = _mock_response()
    mock_parse.return_value = MagicMock(bozo=False, entries=[_make_entry()])
    articles = fetch_feed("https://fake-feed.com/rss", "Test Feed", max_age_hours=24)
    assert len(articles) == 1
    assert articles[0]["title"] == "Critical RCE vulnerability found in Apache"
    assert articles[0]["source"] == "Test Feed"
    mock_get.assert_called_once_with("https://fake-feed.com/rss", timeout=15)
    mock_parse.assert_called_once()


@patch("src.collectors.rss_collector.requests.get")
def test_fetch_feed_handles_error(mock_get):
    mock_get.side_effect = Exception("Connection error")
    articles = fetch_feed("https://fake-feed.com/rss", "Bad Feed", max_age_hours=24)
    assert articles == []


@patch("src.collectors.rss_collector.feedparser.parse")
@patch("src.collectors.rss_collector.requests.get")
def test_fetch_feed_strips_html_from_summary(mock_get, mock_parse):
    mock_get.return_value = _mock_response()
    entry = _make_entry(summary="<p>Alerta&nbsp;<b>critica</b> en Apache</p>")
    mock_parse.return_value = MagicMock(bozo=False, entries=[entry])
    articles = fetch_feed("https://fake-feed.com/rss", "Test Feed", max_age_hours=24)
    assert articles[0]["summary"] == "Alerta\xa0critica en Apache"


@patch("src.collectors.rss_collector.feedparser.parse")
@patch("src.collectors.rss_collector.requests.get")
def test_fetch_feed_discards_undated_by_default(mock_get, mock_parse):
    mock_get.return_value = _mock_response()
    entry = _make_entry(published_parsed=None)
    mock_parse.return_value = MagicMock(bozo=False, entries=[entry])
    articles = fetch_feed("https://fake-feed.com/rss", "Test Feed", max_age_hours=24)
    assert articles == []


@patch("src.collectors.rss_collector.feedparser.parse")
@patch("src.collectors.rss_collector.requests.get")
def test_fetch_feed_includes_undated_when_enabled(mock_get, mock_parse):
    mock_get.return_value = _mock_response()
    entry = _make_entry(published_parsed=None)
    mock_parse.return_value = MagicMock(bozo=False, entries=[entry])
    articles = fetch_feed(
        "https://fake-feed.com/rss",
        "Test Feed",
        max_age_hours=24,
        include_undated=True,
    )
    assert len(articles) == 1
    assert articles[0]["published"] is None


def test_deduplicate_articles_by_url_and_title():
    articles = [
        {"title": "Same Story", "url": "https://example.com/a"},
        {"title": "Same Story", "url": "https://other.com/b"},
        {"title": "Other", "url": "https://example.com/a/"},
        {"title": "Unique", "url": "https://example.com/unique"},
    ]
    unique = deduplicate_articles(articles)
    assert [a["title"] for a in unique] == ["Same Story", "Unique"]


@patch("src.collectors.rss_collector.fetch_feed")
@patch("src.collectors.rss_collector.load_config")
def test_collect_all_aggregates_feeds(mock_config, mock_fetch):
    mock_config.return_value = {
        "rss_feeds": [
            {"name": "Feed A", "url": "https://a.com/rss"},
            {"name": "Feed B", "url": "https://b.com/rss"},
        ],
        "max_age_hours": 24,
        "max_items_per_feed": 10,
    }
    mock_fetch.side_effect = [
        [{"title": "Article A", "source": "Feed A", "url": "https://a.com/1", "summary": "", "published": None}],
        [{"title": "Article B", "source": "Feed B", "url": "https://b.com/1", "summary": "", "published": None}],
    ]
    articles = collect_all()
    assert len(articles) == 2
