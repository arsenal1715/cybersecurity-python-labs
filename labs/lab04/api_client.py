"""NVD API client for laboratory work 4."""

import os
from typing import Any

import requests

API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
TIMEOUT = (3.05, 10)


def build_headers() -> dict[str, str]:
    """Build HTTP headers with an optional API key."""
    headers = {"Accept": "application/json"}

    api_key = os.getenv("NVD_API_KEY", "").strip()

    if api_key:
        headers["apiKey"] = api_key

    return headers


def fetch_response(cve_id: str) -> Any:
    """Fetch a single CVE response from NVD."""
    try:
        response = requests.get(
            API_URL,
            params={"cveId": cve_id},
            headers=build_headers(),
            timeout=TIMEOUT,
            allow_redirects=False,
        )

        response.raise_for_status()

    except requests.exceptions.Timeout:
        raise ValueError("NVD request timed out") from None

    except requests.exceptions.ConnectionError:
        raise ValueError("NVD connection failed") from None

    except requests.exceptions.HTTPError as error:
        status = error.response.status_code if error.response is not None else "unknown"
        raise ValueError(f"NVD HTTP error: {status}") from None

    except requests.exceptions.RequestException:
        raise ValueError("NVD request failed") from None

    if response.status_code != 200:
        raise ValueError(f"Unexpected HTTP status: {response.status_code}")

    try:
        return response.json()

    except ValueError:
        raise ValueError("Invalid JSON response from NVD") from None
