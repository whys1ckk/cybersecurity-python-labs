"""Інтеграційні тести командного інтерфейсу."""

import json
from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client, main
from labs.lab04.tests.conftest import SAMPLE_CVE, SAMPLE_PATH, make_payload


@pytest.fixture
def no_network(monkeypatch) -> Mock:
    """Підмінити отримання з NVD двійником, що фіксує виклики."""
    fake_fetch = Mock(side_effect=AssertionError("мережевий запит не очікувався"))
    monkeypatch.setattr(api_client, "fetch_response", fake_fetch)
    return fake_fetch


def test_local_run_prints_report_without_network(capsys, no_network):
    code = main.main(["--cve", SAMPLE_CVE, "--input", str(SAMPLE_PATH)])
    out, err = capsys.readouterr()

    assert code == 0
    assert err == ""
    report = json.loads(out)
    assert report["variant"] == 14
    assert report["observed"] == "HIGH"
    assert report["decision"] == "other"
    no_network.assert_not_called()


def test_local_output_keeps_unicode(capsys, tmp_path, no_network):
    payload = make_payload()
    payload["vulnerabilities"][0]["cve"]["descriptions"] = [
        {"lang": "en", "value": "Тест ünïcode"}
    ]
    path = tmp_path / "unicode.json"
    path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")

    assert main.main(["--cve", SAMPLE_CVE, "--input", str(path)]) == 0
    assert "Тест ünïcode" in capsys.readouterr().out


def test_missing_file_is_error(capsys, tmp_path, no_network):
    code = main.main(["--cve", SAMPLE_CVE, "--input", str(tmp_path / "missing.json")])
    out, err = capsys.readouterr()
    assert code == 1
    assert out == ""
    assert "не знайдено" in err
    assert "Traceback" not in err


def test_invalid_json_file_is_error(capsys, tmp_path, no_network):
    path = tmp_path / "broken.json"
    path.write_text('{"vulnerabilities": [', encoding="utf-8")
    code = main.main(["--cve", SAMPLE_CVE, "--input", str(path)])
    out, err = capsys.readouterr()
    assert code == 1
    assert out == ""
    assert "некоректний JSON" in err


def test_invalid_data_is_error(capsys, tmp_path, no_network):
    path = tmp_path / "bad_field.json"
    path.write_text(json.dumps(make_payload(availability="MEDIUM")), encoding="utf-8")
    code = main.main(["--cve", SAMPLE_CVE, "--input", str(path)])
    out, err = capsys.readouterr()
    assert code == 1
    assert out == ""
    assert "не пройшли перевірку" in err


def test_not_found_is_success(capsys, tmp_path, no_network):
    path = tmp_path / "empty.json"
    path.write_text(json.dumps({"vulnerabilities": []}), encoding="utf-8")
    assert main.main(["--cve", SAMPLE_CVE, "--input", str(path)]) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "not_found"


@pytest.mark.parametrize(
    "argv",
    [
        ["--cve", "cve-2099-10001"],
        ["--cve", "CVE-99-10001"],
        ["--cve", "CVE-2099-123"],
        ["--cve", "CVE-2099-10001 "],
        [],
    ],
)
def test_invalid_arguments_exit_with_2(argv, capsys, no_network):
    with pytest.raises(SystemExit) as caught:
        main.main(argv)
    assert caught.value.code == 2
    assert capsys.readouterr().err
    no_network.assert_not_called()


@pytest.mark.parametrize("variant", [0, 16, True, "14"])
def test_invalid_variant_exit_with_2(monkeypatch, capsys, variant, no_network):
    monkeypatch.setattr(main, "VARIANT_NUMBER", variant)
    code = main.main(["--cve", SAMPLE_CVE, "--input", str(SAMPLE_PATH)])
    assert code == 2
    assert "VARIANT_NUMBER" in capsys.readouterr().err


def test_network_mode_uses_client(monkeypatch, capsys):
    fake_fetch = Mock(return_value=make_payload(score=6.0, availability="LOW"))
    monkeypatch.setattr(api_client, "fetch_response", fake_fetch)
    assert main.main(["--cve", SAMPLE_CVE]) == 0
    fake_fetch.assert_called_once_with(SAMPLE_CVE)
    assert json.loads(capsys.readouterr().out)["decision"] == "review"


@pytest.mark.parametrize(
    ("error", "message"),
    [
        (requests.exceptions.ConnectTimeout("секрет у тексті"), "таймауту"),
        (requests.exceptions.ConnectionError("секрет у тексті"), "з'єднатися"),
        (requests.exceptions.JSONDecodeError("секрет у тексті", "{", 1), "JSON"),
        (api_client.UnexpectedStatusError(301), "301"),
    ],
)
def test_network_errors_are_reported(monkeypatch, capsys, error, message):
    monkeypatch.setattr(api_client, "fetch_response", Mock(side_effect=error))
    assert main.main(["--cve", SAMPLE_CVE]) == 1
    out, err = capsys.readouterr()
    assert out == ""
    assert message in err
    assert "секрет у тексті" not in err
    assert "Traceback" not in err


def test_http_error_reports_status_without_key_or_body(monkeypatch, capsys):
    monkeypatch.setenv("NVD_API_KEY", "fake-test-key")
    response = Mock(spec=requests.Response)
    response.status_code = 404
    response.text = "тіло помилкової відповіді"
    response.raise_for_status.side_effect = requests.exceptions.HTTPError(
        "404 Client Error", response=response
    )
    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))

    assert main.main(["--cve", SAMPLE_CVE]) == 1
    err = capsys.readouterr().err
    assert "404" in err
    assert "fake-test-key" not in err
    assert "тіло помилкової відповіді" not in err
