"""Консольна утиліта: запис CVE з NVD, правило варіанта та JSON-звіт.

Приклади запуску з кореня репозиторію:
    python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
    python -m labs.lab04.main --cve CVE-2021-44228
"""

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

import requests

from labs.lab04 import analysis, api_client
from shared.student import VARIANT_NUMBER

CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")

EXIT_OK = 0
EXIT_DATA_ERROR = 1
EXIT_USAGE_ERROR = 2


def cve_id_type(value: str) -> str:
    """Перевірити повний збіг ідентифікатора з шаблоном CVE-YYYY-NNNN."""
    if CVE_PATTERN.fullmatch(value) is None:
        raise argparse.ArgumentTypeError(
            f"неправильний ідентифікатор {value!r}, очікується формат CVE-2021-44228"
        )
    return value


def build_parser() -> argparse.ArgumentParser:
    """Створити парсер аргументів командного рядка."""
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab04.main",
        description="Перегляд запису CVE з NVD і правило відбору варіанта.",
    )
    parser.add_argument(
        "--cve", required=True, type=cve_id_type, help="ідентифікатор CVE"
    )
    parser.add_argument(
        "--input", type=Path, help="локальний JSON-файл відповіді NVD (без мережі)"
    )
    return parser


def load_response(path: Path) -> Any:
    """Прочитати локальну відповідь NVD з UTF-8 JSON-файла."""
    with Path(path).open(encoding="utf-8") as file:
        return json.load(file)


def _is_valid_variant(variant: Any) -> bool:
    return (
        isinstance(variant, int)
        and not isinstance(variant, bool)
        and 1 <= variant <= 15
    )


def _error(message: str) -> None:
    print(f"Помилка: {message}", file=sys.stderr)


def _read_file(path: Path) -> tuple[Any, int]:
    """Прочитати файл; повернути (дані, код завершення)."""
    try:
        return load_response(path), EXIT_OK
    except UnicodeDecodeError:
        _error(f"файл {path} не є текстом у кодуванні UTF-8.")
    except json.JSONDecodeError as error:
        _error(f"файл {path} містить некоректний JSON (рядок {error.lineno}).")
    except FileNotFoundError:
        _error(f"файл {path} не знайдено.")
    except OSError as error:
        _error(f"не вдалося прочитати файл {path}: {error.strerror}.")
    return None, EXIT_DATA_ERROR


def _download(cve_id: str) -> tuple[Any, int]:
    """Отримати відповідь NVD; повернути (дані, код завершення)."""
    try:
        return api_client.fetch_response(cve_id), EXIT_OK
    except requests.exceptions.Timeout:
        _error("NVD не відповів у межах таймауту.")
    except requests.exceptions.ConnectionError:
        _error("не вдалося з'єднатися з NVD.")
    except requests.exceptions.HTTPError as error:
        status = (
            error.response.status_code if error.response is not None else "невідомий"
        )
        _error(f"NVD повернув HTTP-помилку зі статусом {status}.")
    except api_client.UnexpectedStatusError as error:
        _error(f"NVD повернув неочікуваний статус {error.status_code}, очікувався 200.")
    except requests.exceptions.JSONDecodeError:
        _error("відповідь NVD не є коректним JSON.")
    except requests.exceptions.RequestException:
        _error("запит до NVD не виконано.")
    return None, EXIT_DATA_ERROR


def main(argv: list[str] | None = None) -> int:
    """Запустити утиліту й повернути код завершення (0, 1 або 2)."""
    if not _is_valid_variant(VARIANT_NUMBER):
        _error("VARIANT_NUMBER у shared/student.py має бути цілим числом від 1 до 15.")
        return EXIT_USAGE_ERROR
    args = build_parser().parse_args(argv)

    if args.input is not None:
        payload, code = _read_file(args.input)
    else:
        payload, code = _download(args.cve)
    if code != EXIT_OK:
        return code

    try:
        record = analysis.extract_record(payload, args.cve)
        report = analysis.build_report(record, args.cve, VARIANT_NUMBER)
    except ValueError as error:
        _error(f"дані не пройшли перевірку: {error}.")
        return EXIT_DATA_ERROR

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
