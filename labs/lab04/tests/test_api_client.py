"""Tests for NVD API client."""

from unittest.mock import Mock

import pytest
import requests

from labs.lab04.api_client import (
    API_URL,
    TIMEOUT,
    build_headers,
    fetch_response,
)

CVE_ID = "CVE-2099-10001"


def test_headers_without_api_key(monkeypatch):
    monkeypatch.delenv("NVD_API_KEY", raising=False)

    assert build_headers() == {
        "Accept": "application/json",
    }


def test_headers_with_api_key(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "test-key")

    assert build_headers() == {
        "Accept": "application/json",
        "apiKey": "test-key",
    }


def test_headers_with_empty_api_key(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "   ")

    assert build_headers() == {
        "Accept": "application/json",
    }


def test_successful_response(monkeypatch):
    payload = {"vulnerabilities": []}

    response = Mock()
    response.status_code = 200
    response.json.return_value = payload

    mock_get = Mock(return_value=response)
    monkeypatch.setattr(requests, "get", mock_get)

    assert fetch_response(CVE_ID) == payload

    mock_get.assert_called_once_with(
        API_URL,
        params={"cveId": CVE_ID},
        headers={"Accept": "application/json"},
        timeout=TIMEOUT,
        allow_redirects=False,
    )

    response.raise_for_status.assert_called_once()


def test_timeout(monkeypatch):
    mock_get = Mock(side_effect=requests.exceptions.Timeout())
    monkeypatch.setattr(requests, "get", mock_get)

    with pytest.raises(ValueError, match="timed out"):
        fetch_response(CVE_ID)


def test_connection_error(monkeypatch):
    mock_get = Mock(side_effect=requests.exceptions.ConnectionError())
    monkeypatch.setattr(requests, "get", mock_get)

    with pytest.raises(ValueError, match="connection failed"):
        fetch_response(CVE_ID)


@pytest.mark.parametrize("status", [403, 404, 429, 500])
def test_http_error(monkeypatch, status):
    response = Mock()
    response.status_code = status

    response.raise_for_status.side_effect = requests.exceptions.HTTPError(
        response=response
    )

    monkeypatch.setattr(
        requests,
        "get",
        Mock(return_value=response),
    )

    with pytest.raises(
        ValueError,
        match=f"NVD HTTP error: {status}",
    ):
        fetch_response(CVE_ID)


def test_request_exception(monkeypatch):
    mock_get = Mock(side_effect=requests.exceptions.RequestException())
    monkeypatch.setattr(requests, "get", mock_get)

    with pytest.raises(ValueError, match="request failed"):
        fetch_response(CVE_ID)


def test_unexpected_status(monkeypatch):
    response = Mock()
    response.status_code = 302

    monkeypatch.setattr(
        requests,
        "get",
        Mock(return_value=response),
    )

    with pytest.raises(
        ValueError,
        match="Unexpected HTTP status: 302",
    ):
        fetch_response(CVE_ID)


def test_invalid_json(monkeypatch):
    response = Mock()
    response.status_code = 200
    response.json.side_effect = ValueError("Invalid JSON")

    monkeypatch.setattr(
        requests,
        "get",
        Mock(return_value=response),
    )

    with pytest.raises(
        ValueError,
        match="Invalid JSON response from NVD",
    ):
        fetch_response(CVE_ID)
