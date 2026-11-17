"""Перевірка відповіді NVD, вибір оцінки CVSS v3.1 і правило варіанта.

Функції модуля працюють лише з переданими аргументами: не читають файлів,
змінних середовища чи часу, не виконують HTTP-запитів і нічого не друкують.
За порушення контракту даних піднімається DataContractError (підклас ValueError).
"""

import math
from typing import Any

# Правило варіанта: (поріг T, поле cvssData, очікуване значення).
RULES: dict[int, tuple[float, str, str]] = {
    1: (7.0, "attackVector", "NETWORK"),
    2: (8.0, "attackComplexity", "LOW"),
    3: (7.0, "privilegesRequired", "NONE"),
    4: (8.0, "userInteraction", "NONE"),
    5: (7.0, "confidentialityImpact", "HIGH"),
    6: (7.0, "integrityImpact", "HIGH"),
    7: (7.0, "availabilityImpact", "HIGH"),
    8: (9.0, "scope", "CHANGED"),
    9: (5.0, "attackVector", "LOCAL"),
    10: (6.0, "privilegesRequired", "LOW"),
    11: (6.0, "userInteraction", "REQUIRED"),
    12: (6.0, "confidentialityImpact", "LOW"),
    13: (6.0, "integrityImpact", "LOW"),
    14: (6.0, "availabilityImpact", "LOW"),
    15: (8.0, "attackComplexity", "HIGH"),
}

# Допустимі значення полів cvssData, що використовуються у варіантах.
ALLOWED_VALUES: dict[str, frozenset[str]] = {
    "attackVector": frozenset({"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"}),
    "attackComplexity": frozenset({"LOW", "HIGH"}),
    "privilegesRequired": frozenset({"NONE", "LOW", "HIGH"}),
    "userInteraction": frozenset({"NONE", "REQUIRED"}),
    "scope": frozenset({"UNCHANGED", "CHANGED"}),
    "confidentialityImpact": frozenset({"NONE", "LOW", "HIGH"}),
    "integrityImpact": frozenset({"NONE", "LOW", "HIGH"}),
    "availabilityImpact": frozenset({"NONE", "LOW", "HIGH"}),
}

REJECTED_STATUS = "Rejected"


class DataContractError(ValueError):
    """Відповідь NVD або запис порушує контракт даних програми."""


def _optional_string(container: dict[str, Any], key: str, where: str) -> str | None:
    """Повернути None для відсутнього поля або непорожній рядок для наявного."""
    if key not in container:
        return None
    value = container[key]
    if not isinstance(value, str) or not value.strip():
        raise DataContractError(f"поле {where}.{key} має бути непорожнім рядком")
    return value


def _english_description(cve: dict[str, Any]) -> str | None:
    """Вибрати перший непорожній англійський опис або None."""
    if "descriptions" not in cve:
        return None
    descriptions = cve["descriptions"]
    if not isinstance(descriptions, list):
        raise DataContractError("поле cve.descriptions має бути списком")
    for item in descriptions:
        if not isinstance(item, dict):
            raise DataContractError("елементи cve.descriptions мають бути об'єктами")
        lang, value = item.get("lang"), item.get("value")
        if not isinstance(lang, str) or not isinstance(value, str):
            raise DataContractError(
                "lang і value в cve.descriptions мають бути рядками"
            )
    for item in descriptions:
        if item["lang"] == "en" and item["value"].strip():
            return item["value"].strip()
    return None


def _is_valid_score(value: Any) -> bool:
    """Перевірити, що оцінка є скінченним числом від 0 до 10, але не bool."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return math.isfinite(value) and 0 <= value <= 10


def _select_cvss(cve: dict[str, Any]) -> dict[str, Any] | None:
    """Перевірити metrics.cvssMetricV31 і повернути дані вибраної оцінки."""
    if "metrics" not in cve:
        return None
    metrics = cve["metrics"]
    if not isinstance(metrics, dict):
        raise DataContractError("поле cve.metrics має бути об'єктом")
    if "cvssMetricV31" not in metrics:
        return None
    entries = metrics["cvssMetricV31"]
    if not isinstance(entries, list):
        raise DataContractError("поле metrics.cvssMetricV31 має бути списком")
    if not entries:
        return None
    if not all(isinstance(entry, dict) for entry in entries):
        raise DataContractError("елементи metrics.cvssMetricV31 мають бути об'єктами")

    selected = next(
        (entry for entry in entries if entry.get("type") == "Primary"), entries[0]
    )
    cvss_data = selected.get("cvssData")
    if not isinstance(cvss_data, dict):
        raise DataContractError("поле cvssData вибраної оцінки має бути об'єктом")
    score = cvss_data.get("baseScore")
    if not _is_valid_score(score):
        raise DataContractError("baseScore має бути скінченним числом від 0 до 10")

    version = _optional_string(cvss_data, "version", "cvssData")
    if version is not None and version != "3.1":
        raise DataContractError('cvssData.version має дорівнювати "3.1"')
    return {
        "score": score,
        "source": _optional_string(selected, "source", "cvssMetricV31"),
        "version": version,
        "vector": _optional_string(cvss_data, "vectorString", "cvssData"),
        "data": dict(cvss_data),
    }


def extract_record(payload: Any, cve_id: str) -> dict[str, Any] | None:
    """Перевірити відповідь NVD і повернути внутрішній запис або None.

    None означає, що запис не знайдено (порожній список vulnerabilities).
    Формат внутрішнього запису:

        {
            "vuln_status": str | None,   # vulnStatus або None, якщо відсутній
            "description": str | None,   # перший непорожній опис "en"
            "cvss": None | {             # вибрана оцінка CVSS v3.1
                "score": int | float,    # cvssData.baseScore, 0-10
                "source": str | None,    # source вибраної оцінки
                "version": str | None,   # cvssData.version ("3.1")
                "vector": str | None,    # cvssData.vectorString
                "data": dict,            # копія cvssData для поля варіанта
            },
        }

    Для статусу Rejected або відсутнього статусу оцінки не аналізуються
    і "cvss" дорівнює None. Отриманий payload не змінюється.
    """
    if not isinstance(payload, dict):
        raise DataContractError("відповідь має бути JSON-об'єктом")
    vulnerabilities = payload.get("vulnerabilities")
    if not isinstance(vulnerabilities, list):
        raise DataContractError("поле vulnerabilities має бути списком")
    if not vulnerabilities:
        return None
    if len(vulnerabilities) > 1:
        raise DataContractError(
            "для точного ідентифікатора очікується не більше одного запису"
        )

    item = vulnerabilities[0]
    if not isinstance(item, dict) or not isinstance(item.get("cve"), dict):
        raise DataContractError("елемент vulnerabilities має містити об'єкт cve")
    cve = item["cve"]
    if cve.get("id") != cve_id:
        raise DataContractError("cve.id не збігається із запитаним ідентифікатором")

    status = _optional_string(cve, "vulnStatus", "cve")
    record: dict[str, Any] = {
        "vuln_status": status,
        "description": _english_description(cve),
        "cvss": None,
    }
    if status is None or status == REJECTED_STATUS:
        return record
    record["cvss"] = _select_cvss(cve)
    return record


def _rule_for(variant: Any) -> dict[str, Any]:
    """Повернути правило варіанта у форматі звіту."""
    if (
        isinstance(variant, bool)
        or not isinstance(variant, int)
        or variant not in RULES
    ):
        raise DataContractError("номер варіанта має бути цілим числом від 1 до 15")
    threshold, field, expected = RULES[variant]
    return {"threshold": threshold, "field": field, "expected": expected}


def build_report(
    record: dict[str, Any] | None, cve_id: str, variant: int
) -> dict[str, Any]:
    """Застосувати правило варіанта до внутрішнього запису та повернути звіт.

    decision: not_found, rejected, insufficient_data, review або other.
    review означає score >= threshold і cvssData[field] == expected
    в одній і тій самій вибраній оцінці.
    """
    rule = _rule_for(variant)
    report: dict[str, Any] = {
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

    report["description"] = record["description"]
    report["vuln_status"] = record["vuln_status"]
    if record["vuln_status"] == REJECTED_STATUS:
        report["decision"] = "rejected"
        return report
    cvss = record["cvss"]
    if record["vuln_status"] is None or cvss is None:
        report["decision"] = "insufficient_data"
        return report

    report.update(
        cvss_version=cvss["version"],
        score=cvss["score"],
        score_source=cvss["source"],
        vector=cvss["vector"],
    )
    field = rule["field"]
    if field not in cvss["data"]:
        report["decision"] = "insufficient_data"
        return report
    observed = cvss["data"][field]
    if not isinstance(observed, str) or observed not in ALLOWED_VALUES[field]:
        raise DataContractError(f"недопустиме значення cvssData.{field}")

    report["observed"] = observed
    matches = cvss["score"] >= rule["threshold"] and observed == rule["expected"]
    report["decision"] = "review" if matches else "other"
    return report
