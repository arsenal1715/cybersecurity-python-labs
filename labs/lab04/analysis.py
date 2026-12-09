# ruff: noqa: TRY004
"""NVD response analysis for laboratory work 4."""

from typing import Any


def optional_text(data: dict, key: str) -> str | None:
    """Validate an optional text field."""
    if key not in data:
        return None

    value = data[key]

    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Invalid field: {key}")

    return value


def extract_record(payload: Any, cve_id: str) -> dict | None:
    """Extract status, description and selected CVSS metric."""
    if not isinstance(payload, dict):
        raise ValueError("Invalid NVD response")

    vulnerabilities = payload.get("vulnerabilities")

    if not isinstance(vulnerabilities, list):
        raise ValueError("Invalid vulnerabilities")

    if not vulnerabilities:
        return None

    if len(vulnerabilities) != 1:
        raise ValueError("Expected one vulnerability")

    item = vulnerabilities[0]

    if not isinstance(item, dict):
        raise ValueError("Invalid vulnerability")

    cve = item.get("cve")

    if not isinstance(cve, dict) or cve.get("id") != cve_id:
        raise ValueError("CVE identifier mismatch")

    status = optional_text(cve, "vulnStatus")
    descriptions = cve.get("descriptions", [])

    if not isinstance(descriptions, list):
        raise ValueError("Invalid descriptions")

    description = None

    for entry in descriptions:
        if not isinstance(entry, dict):
            raise ValueError("Invalid description")

        lang = entry.get("lang")
        value = entry.get("value")

        if not isinstance(lang, str) or not isinstance(value, str):
            raise ValueError("Invalid description fields")

        if lang == "en" and value.strip() and description is None:
            description = value

    record = {
        "description": description,
        "vuln_status": status,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "cvss_data": {},
    }

    if status is None or status == "Rejected":
        return record

    metrics = cve.get("metrics", {})

    if not isinstance(metrics, dict):
        raise ValueError("Invalid metrics")

    entries = metrics.get("cvssMetricV31", [])

    if not isinstance(entries, list):
        raise ValueError("Invalid CVSS metrics")

    if not entries:
        return record

    if any(not isinstance(entry, dict) for entry in entries):
        raise ValueError("Invalid metric entry")

    selected = next(
        (entry for entry in entries if entry.get("type") == "Primary"),
        entries[0],
    )

    data = selected.get("cvssData")

    if not isinstance(data, dict):
        raise ValueError("Invalid cvssData")

    score = data.get("baseScore")

    if (
        isinstance(score, bool)
        or not isinstance(score, (int, float))
        or not 0 <= score <= 10
    ):
        raise ValueError("Invalid baseScore")

    version = optional_text(data, "version")

    if version is not None and version != "3.1":
        raise ValueError("Invalid CVSS version")

    record.update(
        {
            "cvss_version": version,
            "score": score,
            "score_source": optional_text(selected, "source"),
            "vector": optional_text(data, "vectorString"),
            "cvss_data": data.copy(),
        }
    )

    return record


def build_report(
    record: dict | None,
    cve_id: str,
    variant: int,
) -> dict:
    """Build a JSON-compatible report for variant 8."""
    if type(variant) is not int or variant != 8:
        raise ValueError("Expected variant 8")

    rule = {
        "threshold": 9.0,
        "field": "scope",
        "expected": "CHANGED",
    }

    report = {
        "cve_id": cve_id,
        "variant": variant,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": rule,
        "observed": None,
        "decision": "not_found",
    }

    if record is None:
        return report

    for key in (
        "description",
        "vuln_status",
        "cvss_version",
        "score",
        "score_source",
        "vector",
    ):
        report[key] = record[key]

    if record["vuln_status"] == "Rejected":
        report["decision"] = "rejected"
        return report

    if record["vuln_status"] is None or record["score"] is None:
        report["decision"] = "insufficient_data"
        return report

    data = record["cvss_data"]

    if "scope" not in data:
        report["decision"] = "insufficient_data"
        return report

    observed = data["scope"]

    if observed not in ("CHANGED", "UNCHANGED"):
        raise ValueError("Invalid scope")

    report["observed"] = observed

    if record["score"] >= 9.0 and observed == "CHANGED":
        report["decision"] = "review"
    else:
        report["decision"] = "other"

    return report
