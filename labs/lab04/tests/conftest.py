"""Спільні фікстури тестів ЛР №4."""

import json
from pathlib import Path

import pytest

SAMPLE_PATH = Path(__file__).resolve().parents[1] / "data" / "nvd_sample.json"
SAMPLE_CVE = "CVE-2099-10001"


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch):
    """Заборонити справжні запити Requests і прибрати успадкований ключ."""
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    monkeypatch.delattr("requests.sessions.Session.request")


@pytest.fixture
def sample_payload() -> dict:
    """Нова копія синтетичної відповіді для кожного тесту."""
    return json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))


def make_payload(
    *,
    score: object = 9.8,
    availability: object = "LOW",
    status: object = "Analyzed",
    metrics: object = None,
    cve_id: str = SAMPLE_CVE,
) -> dict:
    """Побудувати мінімальну відповідь NVD з однією оцінкою CVSS v3.1.

    Значення ... (Ellipsis) для status або availability прибирає поле.
    Явно передане metrics замінює типовий блок оцінок.
    """
    cvss_data = {
        "version": "3.1",
        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
        "baseScore": score,
        "attackVector": "NETWORK",
        "availabilityImpact": availability,
    }
    if availability is ...:
        del cvss_data["availabilityImpact"]
    cve = {
        "id": cve_id,
        "vulnStatus": status,
        "descriptions": [{"lang": "en", "value": "Test vulnerability."}],
        "metrics": {
            "cvssMetricV31": [
                {"source": "nvd@nist.gov", "type": "Primary", "cvssData": cvss_data}
            ]
        },
    }
    if status is ...:
        del cve["vulnStatus"]
    if metrics is not None:
        cve["metrics"] = metrics
    return {"startIndex": 0, "totalResults": 1, "vulnerabilities": [{"cve": cve}]}
