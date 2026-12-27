"""
test_filter.py
Tests unitarios para el modulo de filtrado y clasificacion por severidad.
"""

from unittest.mock import patch

from src.processors.filter import classify_article, filter_and_classify, load_keywords

MOCK_KEYWORDS = {
    "critical": ["RCE", "zero-day", "ransomware"],
    "high": ["vulnerability", "CVE", "malware"],
    "medium": ["patch", "advisory"],
}


@patch("src.processors.filter.load_keywords", return_value=MOCK_KEYWORDS)
def test_classify_critical(mock_kw):
    article = {"title": "New zero-day found in Windows", "summary": "Details here."}
    assert classify_article(article, MOCK_KEYWORDS) == "critical"


@patch("src.processors.filter.load_keywords", return_value=MOCK_KEYWORDS)
def test_classify_high(mock_kw):
    article = {"title": "CVE-2026-1234 disclosed", "summary": "Affects Linux kernel."}
    assert classify_article(article, MOCK_KEYWORDS) == "high"


@patch("src.processors.filter.load_keywords", return_value=MOCK_KEYWORDS)
def test_classify_low(mock_kw):
    article = {"title": "Tech company releases new logo", "summary": "Rebranding news."}
    assert classify_article(article, MOCK_KEYWORDS) == "low"


def test_source_does_not_trigger_rce():
    article = {
        "title": "Open source project releases update",
        "summary": "The force of the community helped ship it.",
    }
    assert classify_article(article, MOCK_KEYWORDS) == "low"


def test_inflected_keywords_still_match():
    assert classify_article(
        {"title": "New vulnerabilities disclosed", "summary": ""},
        MOCK_KEYWORDS,
    ) == "high"
    assert classify_article(
        {"title": "Vendor patched the bug", "summary": "CISA advisories released"},
        MOCK_KEYWORDS,
    ) == "medium"
    assert classify_article(
        {"title": "Multiple data breaches reported", "summary": ""},
        {"high": ["data breach"]},
    ) == "high"


@patch("src.processors.filter.load_keywords", return_value=MOCK_KEYWORDS)
def test_filter_removes_low_severity(mock_kw):
    articles = [
        {"title": "ransomware hits hospitals", "summary": ""},
        {"title": "Company rebrands", "summary": ""},
        {"title": "CVE-2026-9999 advisory", "summary": ""},
    ]
    result = filter_and_classify(articles)
    assert len(result) == 2
    titles = [a["title"] for a in result]
    assert "Company rebrands" not in titles


@patch("src.processors.filter.load_keywords", return_value=MOCK_KEYWORDS)
def test_filter_orders_by_severity(mock_kw):
    articles = [
        {"title": "patch released", "summary": ""},
        {"title": "ransomware campaign", "summary": ""},
        {"title": "CVE disclosed", "summary": ""},
    ]
    result = filter_and_classify(articles)
    severities = [a["severity"] for a in result]
    assert severities[0] == "critical"


def _write_sources(tmp_path, content: str):
    path = tmp_path / "sources.yaml"
    path.write_text(content, encoding="utf-8")
    return path


def test_none_title_and_summary_are_treated_as_empty():
    keywords = {"high": ["none"], "critical": [], "medium": []}
    article = {"title": None, "summary": None}
    assert classify_article(article, keywords) == "low"

    article = {"title": None, "summary": "CVE-2026-1234 disclosed"}
    assert classify_article(article, MOCK_KEYWORDS) == "high"

    article = {"title": "CVE-2026-1234 disclosed", "summary": None}
    assert classify_article(article, MOCK_KEYWORDS) == "high"


def test_null_keyword_level_does_not_crash():
    keywords = {"critical": None, "high": ["CVE"], "medium": []}
    article = {"title": "CVE-2026-1234 disclosed", "summary": "Affects Linux kernel."}
    assert classify_article(article, keywords) == "high"


def test_string_keyword_level_is_treated_as_single_keyword():
    keywords = {"critical": [], "high": "CVE", "medium": []}
    cve_article = {"title": "CVE-2026-1234 disclosed", "summary": "Affects Linux kernel."}
    logo_article = {"title": "A new logo for the company", "summary": "Rebranding news."}

    assert classify_article(cve_article, keywords) == "high"
    # Si se iterara el string letra a letra, "A" coincidiria con la keyword "a".
    assert classify_article(logo_article, keywords) == "low"


def test_non_string_keyword_items_are_ignored():
    keywords = {"critical": [], "high": [123, None, "CVE", ""], "medium": ["patch"]}
    article = {"title": "CVE-2026-1234 disclosed", "summary": ""}
    assert classify_article(article, keywords) == "high"


def test_load_keywords_normalizes_null_and_string_levels(tmp_path, monkeypatch, caplog):
    config_path = _write_sources(
        tmp_path,
        """
keywords:
  critical:
  high: "CVE"
  medium:
    - patch
    - 42
    - null
    - ""
  unknown_level:
    - ignore-me
""",
    )
    monkeypatch.setattr("src.processors.filter.CONFIG_PATH", config_path)

    with caplog.at_level("WARNING"):
        keywords = load_keywords()

    assert keywords["critical"] == []
    assert keywords["high"] == ["CVE"]
    assert keywords["medium"] == ["patch"]
    assert "unknown_level" not in keywords
    assert caplog.text


def test_load_keywords_missing_file_returns_empty_and_logs(tmp_path, monkeypatch, caplog):
    missing = tmp_path / "does-not-exist.yaml"
    monkeypatch.setattr("src.processors.filter.CONFIG_PATH", missing)

    with caplog.at_level("ERROR"):
        keywords = load_keywords()

    assert keywords == {"critical": [], "high": [], "medium": []}
    assert caplog.text


def test_load_keywords_null_or_invalid_mapping_returns_empty(tmp_path, monkeypatch, caplog):
    config_path = _write_sources(tmp_path, "keywords: null\n")
    monkeypatch.setattr("src.processors.filter.CONFIG_PATH", config_path)

    with caplog.at_level("ERROR"):
        keywords = load_keywords()

    assert keywords == {"critical": [], "high": [], "medium": []}
    assert caplog.text

    config_path.write_text("keywords:\n  - CVE\n  - malware\n", encoding="utf-8")
    with caplog.at_level("ERROR"):
        keywords = load_keywords()

    assert keywords == {"critical": [], "high": [], "medium": []}


def test_filter_and_classify_survives_malformed_keywords(tmp_path, monkeypatch):
    config_path = _write_sources(
        tmp_path,
        """
keywords:
  critical:
  high: "CVE"
  medium:
    - patch
    - 7
""",
    )
    monkeypatch.setattr("src.processors.filter.CONFIG_PATH", config_path)

    articles = [
        {"title": None, "summary": "CVE-2026-1234 disclosed"},
        {"title": "A new logo for the company", "summary": None},
        {"title": "Vendor patch released", "summary": ""},
    ]
    result = filter_and_classify(articles)
    titles = [a["title"] for a in result]
    severities = {a["title"]: a["severity"] for a in result}

    assert None in titles
    assert severities[None] == "high"
    assert "A new logo for the company" not in titles
    assert severities["Vendor patch released"] == "medium"


def test_filter_and_classify_missing_config_classifies_all_as_low(tmp_path, monkeypatch):
    monkeypatch.setattr(
        "src.processors.filter.CONFIG_PATH",
        tmp_path / "missing.yaml",
    )
    articles = [
        {"title": "ransomware hits hospitals", "summary": ""},
        {"title": "CVE disclosed", "summary": ""},
    ]
    assert filter_and_classify(articles) == []
