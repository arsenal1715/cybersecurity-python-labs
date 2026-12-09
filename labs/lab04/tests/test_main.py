"""Tests for laboratory work 4 CLI."""

import json
from pathlib import Path
from unittest.mock import Mock

import pytest

from labs.lab04.main import load_response, main

CVE_ID = "CVE-2099-10001"

SAMPLE_PATH = Path(__file__).resolve().parents[1] / "data" / "nvd_sample.json"


def test_load_response():
    payload = load_response(SAMPLE_PATH)

    assert isinstance(payload, dict)
    assert "vulnerabilities" in payload


def test_local_input(capsys):
    result = main(["--cve", CVE_ID, "--input", str(SAMPLE_PATH)])

    captured = capsys.readouterr()
    report = json.loads(captured.out)

    assert result == 0
    assert report["cve_id"] == CVE_ID
    assert report["variant"] == 8
    assert report["score"] == 10.0
    assert report["decision"] == "review"


def test_api_input(monkeypatch, capsys):
    payload = load_response(SAMPLE_PATH)
    fetch = Mock(return_value=payload)

    monkeypatch.setattr(
        "labs.lab04.main.fetch_response",
        fetch,
    )

    result = main(["--cve", CVE_ID])

    report = json.loads(capsys.readouterr().out)

    assert result == 0
    assert report["decision"] == "review"

    fetch.assert_called_once_with(CVE_ID)


def test_invalid_cve(capsys):
    with pytest.raises(SystemExit) as error:
        main(["--cve", "INVALID"])

    assert error.value.code == 2
    assert "Invalid CVE identifier" in capsys.readouterr().err


def test_missing_cve():
    with pytest.raises(SystemExit) as error:
        main([])

    assert error.value.code == 2


def test_missing_file(tmp_path, capsys):
    path = tmp_path / "missing.json"

    result = main(["--cve", CVE_ID, "--input", str(path)])

    assert result == 1
    assert "File error" in capsys.readouterr().err


def test_invalid_json(tmp_path, capsys):
    path = tmp_path / "invalid.json"

    path.write_text("invalid json", encoding="utf-8")

    result = main(["--cve", CVE_ID, "--input", str(path)])

    assert result == 1
    assert "Invalid JSON file" in capsys.readouterr().err


def test_invalid_response(tmp_path, capsys):
    path = tmp_path / "invalid_response.json"

    path.write_text("{}", encoding="utf-8")

    result = main(["--cve", CVE_ID, "--input", str(path)])

    assert result == 1
    assert "Error:" in capsys.readouterr().err


def test_api_error(monkeypatch, capsys):
    monkeypatch.setattr(
        "labs.lab04.main.fetch_response",
        Mock(side_effect=ValueError("NVD request failed")),
    )

    result = main(["--cve", CVE_ID])

    assert result == 1
    assert "NVD request failed" in capsys.readouterr().err


@pytest.mark.parametrize("variant", [0, 16, True, "8"])
def test_invalid_variant(monkeypatch, capsys, variant):
    monkeypatch.setattr(
        "labs.lab04.main.VARIANT_NUMBER",
        variant,
    )

    result = main(["--cve", CVE_ID])

    assert result == 2
    assert "Invalid variant number" in capsys.readouterr().err


def test_not_found(tmp_path, capsys):
    path = tmp_path / "empty.json"

    path.write_text(
        json.dumps({"vulnerabilities": []}),
        encoding="utf-8",
    )

    result = main(["--cve", CVE_ID, "--input", str(path)])

    report = json.loads(capsys.readouterr().out)

    assert result == 0
    assert report["decision"] == "not_found"
