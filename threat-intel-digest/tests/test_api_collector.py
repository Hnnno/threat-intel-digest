"""
test_api_collector.py
Tests unitarios para el modulo de consulta a APIs de threat intelligence.
"""

from unittest.mock import MagicMock, patch

import requests

from src.collectors.api_collector import (
    _max_ioc_enrichment,
    collect_all,
    extract_public_ips,
    get_abuseipdb_report,
    get_otx_latest_pulses,
    get_shodan_ip_info,
    get_top_abusive_ips,
    get_virustotal_ip_report,
)

SAMPLE_IP = "185.220.101.45"


@patch("src.collectors.api_collector.requests.get")
@patch.dict("os.environ", {"VIRUSTOTAL_API_KEY": "fake-key"})
def test_virustotal_returns_report(mock_get):
    mock_get.return_value = MagicMock(
        status_code=200,
        json=lambda: {
            "data": {
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 10,
                        "undetected": 50,
                        "harmless": 5,
                        "suspicious": 0,
                        "timeout": 0,
                    }
                }
            }
        },
    )
    mock_get.return_value.raise_for_status = MagicMock()

    result = get_virustotal_ip_report(SAMPLE_IP)
    assert result is not None
    assert result["ip"] == SAMPLE_IP
    assert result["verdict"] == "malicious"
    assert result["malicious_votes"] == 10


@patch("src.collectors.api_collector.requests.get")
@patch.dict("os.environ", {"VIRUSTOTAL_API_KEY": "fake-key"})
def test_virustotal_handles_request_error(mock_get):
    mock_get.side_effect = requests.RequestException("Connection refused")
    result = get_virustotal_ip_report(SAMPLE_IP)
    assert result is None


@patch("src.collectors.api_collector.requests.get")
@patch.dict("os.environ", {"VIRUSTOTAL_API_KEY": "fake-key"})
def test_virustotal_handles_malformed_payload(mock_get):
    mock_get.return_value = MagicMock(status_code=200, json=lambda: {"data": {}})
    mock_get.return_value.raise_for_status = MagicMock()
    result = get_virustotal_ip_report(SAMPLE_IP)
    assert result is None


@patch.dict("os.environ", {}, clear=True)
def test_virustotal_no_api_key():
    result = get_virustotal_ip_report(SAMPLE_IP)
    assert result is None


@patch("src.collectors.api_collector.requests.get")
@patch.dict("os.environ", {"ABUSEIPDB_API_KEY": "fake-key"})
def test_abuseipdb_returns_report(mock_get):
    mock_get.return_value = MagicMock(
        status_code=200,
        json=lambda: {
            "data": {
                "abuseConfidenceScore": 95,
                "totalReports": 320,
                "countryCode": "RU",
                "isp": "FakeISP",
                "isTor": False,
            }
        },
    )
    mock_get.return_value.raise_for_status = MagicMock()

    result = get_abuseipdb_report(SAMPLE_IP)
    assert result is not None
    assert result["abuse_confidence_score"] == 95
    assert result["country"] == "RU"
    assert result["is_tor"] is False


@patch("src.collectors.api_collector.requests.get")
@patch.dict("os.environ", {"ABUSEIPDB_API_KEY": "fake-key"})
def test_abuseipdb_handles_request_error(mock_get):
    mock_get.side_effect = requests.RequestException("Timeout")
    result = get_abuseipdb_report(SAMPLE_IP)
    assert result is None


@patch("src.collectors.api_collector.requests.get")
@patch.dict("os.environ", {"ABUSEIPDB_API_KEY": "fake-key"})
def test_get_top_abusive_ips_returns_list(mock_get):
    mock_get.return_value = MagicMock(
        status_code=200,
        json=lambda: {
            "data": [
                {
                    "ipAddress": "1.2.3.4",
                    "abuseConfidenceScore": 100,
                    "totalReports": 500,
                    "countryCode": "CN",
                    "lastReportedAt": "2026-04-19T06:00:00Z",
                }
            ]
        },
    )
    mock_get.return_value.raise_for_status = MagicMock()

    result = get_top_abusive_ips(limit=1)
    assert len(result) == 1
    assert result[0]["ip"] == "1.2.3.4"
    assert result[0]["abuse_confidence_score"] == 100


@patch.dict("os.environ", {}, clear=True)
def test_get_top_abusive_ips_no_api_key():
    result = get_top_abusive_ips()
    assert result == []


@patch("src.collectors.api_collector.requests.get")
@patch.dict("os.environ", {"OTX_API_KEY": "fake-key"})
def test_otx_tolerates_null_indicators(mock_get):
    mock_get.return_value = MagicMock(
        status_code=200,
        json=lambda: {
            "results": [
                {
                    "id": "abc",
                    "name": "Pulse",
                    "description": "desc",
                    "author_name": "analyst",
                    "tags": None,
                    "indicators": None,
                    "created": "2026-04-19",
                }
            ]
        },
    )
    mock_get.return_value.raise_for_status = MagicMock()

    pulses = get_otx_latest_pulses(limit=1)
    assert len(pulses) == 1
    assert pulses[0]["ioc_count"] == 0
    assert pulses[0]["indicators"] == []


def test_extract_public_ips_skips_private_and_loopback():
    text = "Hosts 8.8.8.8, 127.0.0.1, 10.0.0.5, 192.168.1.1 and 1.1.1.1"
    ips = extract_public_ips(text)
    assert ips == ["8.8.8.8", "1.1.1.1"]


def test_extract_public_ips_respects_nonpositive_limit():
    text = "Hosts 8.8.8.8 and 1.1.1.1"
    assert extract_public_ips(text, limit=0) == []
    assert extract_public_ips(text, limit=-3) == []
    assert extract_public_ips(text, limit=1) == ["8.8.8.8"]


def test_extract_public_ips_skips_version_like_quads():
    text = "Fixed in version 2.4.62.1 and v1.8.0.1; C2 at 8.8.8.8"
    assert extract_public_ips(text) == ["8.8.8.8"]


def test_extract_public_ips_keeps_ips_after_server_or_over():
    assert extract_public_ips("C2 server 8.8.8.8 observed") == ["8.8.8.8"]
    assert extract_public_ips("traffic over 1.1.1.1") == ["1.1.1.1"]


@patch.dict("os.environ", {"MAX_IOC_ENRICHMENT": "not-a-number"})
def test_invalid_max_ioc_enrichment_falls_back():
    assert _max_ioc_enrichment() == 5


@patch.dict("os.environ", {"MAX_IOC_ENRICHMENT": "0"})
def test_zero_max_ioc_enrichment():
    assert _max_ioc_enrichment() == 0


@patch("src.collectors.api_collector.requests.get")
@patch.dict("os.environ", {"SHODAN_API_KEY": "super-secret-key"})
def test_shodan_masks_api_key_in_errors(mock_get, caplog):
    mock_get.side_effect = requests.RequestException(
        "HTTP error for https://api.shodan.io/shodan/host/1.1.1.1?key=super-secret-key"
    )
    with caplog.at_level("ERROR"):
        result = get_shodan_ip_info("1.1.1.1")
    assert result is None
    assert "super-secret-key" not in caplog.text
    assert "key=***" in caplog.text


@patch("src.collectors.api_collector.enrich_public_ips", return_value=[])
@patch("src.collectors.api_collector.get_otx_latest_pulses", return_value=[])
@patch("src.collectors.api_collector.get_top_abusive_ips")
def test_collect_all_structure(mock_top_ips, mock_otx, mock_enrich):
    mock_top_ips.return_value = []
    result = collect_all()
    assert "top_abusive_ips" in result
    assert "otx_pulses" in result
    assert "enriched_iocs" in result
    assert isinstance(result["top_abusive_ips"], list)
    mock_otx.assert_called_once()
    mock_enrich.assert_called_once()


@patch("src.collectors.api_collector.get_shodan_ip_info", return_value={"ip": SAMPLE_IP, "org": "Example"})
@patch("src.collectors.api_collector.get_abuseipdb_report", return_value={"ip": SAMPLE_IP, "abuse_confidence_score": 10})
@patch("src.collectors.api_collector.get_virustotal_ip_report", return_value={"ip": SAMPLE_IP, "verdict": "clean"})
@patch("src.collectors.api_collector.get_otx_latest_pulses", return_value=[])
@patch("src.collectors.api_collector.get_top_abusive_ips", return_value=[])
@patch.dict(
    "os.environ",
    {
        "VIRUSTOTAL_API_KEY": "vt",
        "ABUSEIPDB_API_KEY": "abuse",
        "SHODAN_API_KEY": "shodan",
    },
)
def test_collect_all_enriches_public_ips_from_articles(
    mock_top, mock_otx, mock_vt, mock_abuse, mock_shodan
):
    articles = [{"title": "C2 at 8.8.8.8", "summary": "Also 127.0.0.1", "url": ""}]
    result = collect_all(articles)
    assert result["enriched_iocs"]
    assert result["enriched_iocs"][0]["ip"] == "8.8.8.8"
    mock_vt.assert_called()
    mock_abuse.assert_called()
    mock_shodan.assert_called()
