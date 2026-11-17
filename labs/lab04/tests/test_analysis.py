"""Модульні тести перевірки даних і правила варіанта 14.

Правило варіанта 14: score >= 6.0 і cvssData.availabilityImpact == "LOW".
"""

import copy
import math

import pytest

from labs.lab04 import analysis
from labs.lab04.tests.conftest import SAMPLE_CVE, make_payload

VARIANT = 14
RULE_14 = {"threshold": 6.0, "field": "availabilityImpact", "expected": "LOW"}


def decide(payload: dict) -> dict:
    record = analysis.extract_record(payload, SAMPLE_CVE)
    return analysis.build_report(record, SAMPLE_CVE, VARIANT)


@pytest.mark.parametrize(
    ("score", "expected_decision"),
    [(5.9, "other"), (6.0, "review"), (6.1, "review"), (9.8, "review")],
)
def test_threshold_with_low_availability(score, expected_decision):
    report = decide(make_payload(score=score, availability="LOW"))
    assert report["decision"] == expected_decision
    assert report["observed"] == "LOW"
    assert report["score"] == score


@pytest.mark.parametrize("availability", ["HIGH", "NONE"])
def test_high_score_with_other_availability_is_other(availability):
    report = decide(make_payload(score=9.8, availability=availability))
    assert report["decision"] == "other"
    assert report["observed"] == availability


def test_integer_score_on_threshold():
    assert decide(make_payload(score=6, availability="LOW"))["decision"] == "review"


def test_sample_file_gives_other_for_variant_14(sample_payload):
    assert decide(sample_payload) == {
        "cve_id": "CVE-2099-10001",
        "variant": 14,
        "description": "Synthetic vulnerability for offline API testing.",
        "vuln_status": "Analyzed",
        "cvss_version": "3.1",
        "score": 9.8,
        "score_source": "nvd@nist.gov",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "rule": RULE_14,
        "observed": "HIGH",
        "decision": "other",
    }


def test_sample_file_gives_review_for_variant_7(sample_payload):
    record = analysis.extract_record(sample_payload, SAMPLE_CVE)
    assert analysis.build_report(record, SAMPLE_CVE, 7)["decision"] == "review"


def test_not_found_keeps_only_request_fields():
    payload = {"startIndex": 0, "totalResults": 0, "vulnerabilities": []}
    assert analysis.extract_record(payload, SAMPLE_CVE) is None
    assert decide(payload) == {
        "cve_id": SAMPLE_CVE,
        "variant": 14,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": RULE_14,
        "observed": None,
        "decision": "not_found",
    }


def test_rejected_ignores_high_score_and_broken_metrics():
    payload = make_payload(status="Rejected", metrics={"cvssMetricV31": "broken"})
    report = decide(payload)
    assert report["decision"] == "rejected"
    assert report["vuln_status"] == "Rejected"
    assert report["description"] == "Test vulnerability."
    assert report["score"] is None
    assert report["observed"] is None


def test_missing_status_is_insufficient_data():
    report = decide(make_payload(status=...))
    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] is None
    assert report["score"] is None


@pytest.mark.parametrize(
    "metrics", [{}, {"cvssMetricV31": []}, {"cvssMetricV2": [{"cvssData": {}}]}]
)
def test_missing_v31_score_is_insufficient_data(metrics):
    report = decide(make_payload(metrics=metrics))
    assert report["decision"] == "insufficient_data"
    assert report["score"] is None


def test_missing_metrics_block_is_insufficient_data():
    payload = make_payload()
    del payload["vulnerabilities"][0]["cve"]["metrics"]
    assert decide(payload)["decision"] == "insufficient_data"


def test_missing_variant_field_is_insufficient_data():
    report = decide(make_payload(score=9.8, availability=...))
    assert report["decision"] == "insufficient_data"
    assert report["score"] == 9.8
    assert report["observed"] is None


@pytest.mark.parametrize("availability", [None, "MEDIUM", "low", 1, True])
def test_invalid_variant_field_raises(availability):
    with pytest.raises(ValueError):
        decide(make_payload(availability=availability))


@pytest.mark.parametrize("score", ["9.8", True, None, -0.1, 10.5, math.inf, math.nan])
def test_invalid_score_raises(score):
    with pytest.raises(ValueError):
        decide(make_payload(score=score))


@pytest.mark.parametrize(
    "metrics",
    [None, [], {"cvssMetricV31": None}, {"cvssMetricV31": {}}, {"cvssMetricV31": [1]}],
)
def test_invalid_metrics_structure_raises(metrics):
    payload = make_payload()
    payload["vulnerabilities"][0]["cve"]["metrics"] = metrics
    with pytest.raises(ValueError):
        decide(payload)


def test_primary_has_priority_over_earlier_secondary():
    metrics = {
        "cvssMetricV31": [
            {
                "source": "secondary@example.org",
                "type": "Secondary",
                "cvssData": {
                    "version": "3.1",
                    "baseScore": 5.0,
                    "availabilityImpact": "HIGH",
                },
            },
            {
                "source": "nvd@nist.gov",
                "type": "Primary",
                "cvssData": {
                    "version": "3.1",
                    "baseScore": 7.5,
                    "availabilityImpact": "LOW",
                },
            },
        ]
    }
    report = decide(make_payload(metrics=metrics))
    assert report["score_source"] == "nvd@nist.gov"
    assert report["score"] == 7.5
    assert report["decision"] == "review"


def test_first_score_is_used_without_primary():
    metrics = {
        "cvssMetricV31": [
            {
                "source": "first@example.org",
                "type": "Secondary",
                "cvssData": {"baseScore": 5.5, "availabilityImpact": "LOW"},
            },
            {
                "source": "second@example.org",
                "type": "Secondary",
                "cvssData": {"baseScore": 9.0, "availabilityImpact": "LOW"},
            },
        ]
    }
    report = decide(make_payload(metrics=metrics))
    assert report["score_source"] == "first@example.org"
    assert report["score"] == 5.5
    assert report["cvss_version"] is None
    assert report["vector"] is None
    assert report["decision"] == "other"


def test_wrong_cvss_version_raises():
    payload = make_payload()
    cvss = payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0][
        "cvssData"
    ]
    cvss["version"] = "3.0"
    with pytest.raises(ValueError):
        decide(payload)


@pytest.mark.parametrize(
    "payload",
    [
        [],
        {},
        {"vulnerabilities": None},
        {"vulnerabilities": [{}]},
        {"vulnerabilities": [{"cve": []}]},
    ],
)
def test_invalid_payload_structure_raises(payload):
    with pytest.raises(ValueError):
        analysis.extract_record(payload, SAMPLE_CVE)


def test_two_results_raise():
    payload = make_payload()
    payload["vulnerabilities"].append(copy.deepcopy(payload["vulnerabilities"][0]))
    with pytest.raises(ValueError):
        analysis.extract_record(payload, SAMPLE_CVE)


def test_other_cve_id_raises():
    with pytest.raises(ValueError):
        analysis.extract_record(make_payload(cve_id="CVE-2099-10002"), SAMPLE_CVE)


@pytest.mark.parametrize("status", ["", "   ", 5, None])
def test_invalid_status_raises(status):
    with pytest.raises(ValueError):
        decide(make_payload(status=status))


def test_first_non_empty_english_description_is_selected():
    payload = make_payload()
    payload["vulnerabilities"][0]["cve"]["descriptions"] = [
        {"lang": "uk", "value": "Опис українською."},
        {"lang": "en", "value": "   "},
        {"lang": "en", "value": "Second English text."},
    ]
    assert decide(payload)["description"] == "Second English text."


def test_invalid_descriptions_raise():
    payload = make_payload()
    payload["vulnerabilities"][0]["cve"]["descriptions"] = [{"lang": "en", "value": 1}]
    with pytest.raises(ValueError):
        decide(payload)


def test_payload_is_not_modified(sample_payload):
    original = copy.deepcopy(sample_payload)
    decide(sample_payload)
    assert sample_payload == original


@pytest.mark.parametrize("variant", [0, 16, True, "14", 14.0])
def test_invalid_variant_in_build_report_raises(variant):
    with pytest.raises(ValueError):
        analysis.build_report(None, SAMPLE_CVE, variant)
