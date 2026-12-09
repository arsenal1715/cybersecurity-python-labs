"""Tests for NVD response analysis."""

import pytest

from labs.lab04.analysis import build_report, extract_record

CVE_ID = "CVE-2099-10001"


def make_payload(
    score=10.0,
    scope="CHANGED",
    status="Analyzed",
):
    return {
        "vulnerabilities": [
            {
                "cve": {
                    "id": CVE_ID,
                    "vulnStatus": status,
                    "descriptions": [
                        {
                            "lang": "en",
                            "value": "Test vulnerability",
                        }
                    ],
                    "metrics": {
                        "cvssMetricV31": [
                            {
                                "type": "Primary",
                                "source": "test@example.com",
                                "cvssData": {
                                    "version": "3.1",
                                    "baseScore": score,
                                    "scope": scope,
                                    "vectorString": (
                                        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
                                    ),
                                },
                            }
                        ]
                    },
                }
            }
        ]
    }


def test_extract_record():
    record = extract_record(make_payload(), CVE_ID)

    assert record["description"] == "Test vulnerability"
    assert record["score"] == 10.0
    assert record["cvss_version"] == "3.1"
    assert record["vuln_status"] == "Analyzed"


def test_empty_vulnerabilities():
    payload = {"vulnerabilities": []}

    assert extract_record(payload, CVE_ID) is None


def test_invalid_payload():
    with pytest.raises(ValueError):
        extract_record([], CVE_ID)


def test_invalid_vulnerabilities():
    with pytest.raises(ValueError):
        extract_record({"vulnerabilities": {}}, CVE_ID)


def test_cve_identifier_mismatch():
    with pytest.raises(ValueError):
        extract_record(make_payload(), "CVE-2099-99999")


def test_invalid_score():
    with pytest.raises(ValueError):
        extract_record(make_payload(score=11), CVE_ID)


def test_boolean_score():
    with pytest.raises(ValueError):
        extract_record(make_payload(score=True), CVE_ID)


def test_review_decision():
    record = extract_record(make_payload(), CVE_ID)
    report = build_report(record, CVE_ID, 8)

    assert report["decision"] == "review"
    assert report["observed"] == "CHANGED"
    assert report["variant"] == 8


def test_threshold_boundary():
    record = extract_record(make_payload(score=9.0), CVE_ID)
    report = build_report(record, CVE_ID, 8)

    assert report["decision"] == "review"


def test_score_below_threshold():
    record = extract_record(make_payload(score=8.9), CVE_ID)
    report = build_report(record, CVE_ID, 8)

    assert report["decision"] == "other"


def test_unchanged_scope():
    record = extract_record(
        make_payload(scope="UNCHANGED"),
        CVE_ID,
    )
    report = build_report(record, CVE_ID, 8)

    assert report["decision"] == "other"


def test_not_found():
    report = build_report(None, CVE_ID, 8)

    assert report["decision"] == "not_found"


def test_rejected():
    record = extract_record(
        make_payload(status="Rejected"),
        CVE_ID,
    )
    report = build_report(record, CVE_ID, 8)

    assert report["decision"] == "rejected"


def test_insufficient_data():
    payload = make_payload()
    payload["vulnerabilities"][0]["cve"]["metrics"] = {}

    record = extract_record(payload, CVE_ID)
    report = build_report(record, CVE_ID, 8)

    assert report["decision"] == "insufficient_data"
