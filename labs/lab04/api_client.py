"""Клієнт NVD CVE API 2.0: заголовки запиту та один GET-запит."""

import os
from typing import Any

import requests

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
REQUEST_TIMEOUT = (3.05, 10)


class UnexpectedStatusError(Exception):
    """Сервер повернув статус без HTTP-помилки, але відмінний від 200."""

    def __init__(self, status_code: int) -> None:
        super().__init__(f"Неочікуваний статус відповіді: {status_code}")
        self.status_code = status_code


def build_headers() -> dict[str, str]:
    """Повернути заголовки запиту до NVD.

    Ключ читається зі змінної середовища NVD_API_KEY під час виклику.
    Відсутнє, порожнє або пробільне значення означає запит без ключа.
    """
    headers = {"Accept": "application/json"}
    api_key = os.getenv("NVD_API_KEY")
    if api_key is not None and api_key.strip():
        headers["apiKey"] = api_key.strip()
    return headers


def fetch_response(cve_id: str) -> Any:
    """Виконати один GET-запит до NVD і повернути декодований JSON.

    Піднімає винятки Requests для мережевих, HTTP- і JSON-помилок та
    UnexpectedStatusError для інших статусів, відмінних від 200
    (зокрема перенаправлень, які не приймаються).
    """
    response = requests.get(
        NVD_API_URL,
        params={"cveId": cve_id},
        headers=build_headers(),
        timeout=REQUEST_TIMEOUT,
        allow_redirects=False,
    )
    response.raise_for_status()
    if response.status_code != 200:
        raise UnexpectedStatusError(response.status_code)
    return response.json()
