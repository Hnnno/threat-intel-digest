"""
test_main.py
Tests unitarios para validacion de SCHEDULE_TIME y tolerancia a fallos.
"""

from unittest.mock import patch

import pytest

from src.main import main, run_pipeline, validate_schedule_time


def test_validate_schedule_time_accepts_hh_mm():
    assert validate_schedule_time("08:00") == "08:00"
    assert validate_schedule_time("23:59") == "23:59"
    assert validate_schedule_time("00:00") == "00:00"


@pytest.mark.parametrize("value", ["8:00", "24:00", "08:60", "noon", "", None, "08:00:00"])
def test_validate_schedule_time_rejects_invalid(value):
    with pytest.raises(ValueError):
        validate_schedule_time(value)


@patch("src.main.rss_collector.collect_all", side_effect=RuntimeError("boom"))
def test_run_pipeline_tolerates_unexpected_errors(mock_collect):
    assert run_pipeline() is False
    mock_collect.assert_called_once()


@patch("src.main.run_pipeline", return_value=False)
def test_main_single_run_returns_nonzero_on_failure(mock_run):
    assert main([]) == 1
    mock_run.assert_called_once()


@patch("src.main.run_pipeline", return_value=True)
def test_main_single_run_returns_zero_on_success(mock_run):
    assert main([]) == 0


@patch.dict("os.environ", {"SCHEDULE_TIME": "25:99"})
def test_main_scheduled_rejects_invalid_schedule_time():
    assert main(["--scheduled"]) == 1
