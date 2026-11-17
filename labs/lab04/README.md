# ЛР №4. Інтеграція з NVD API та автоматизоване тестування

Консольна утиліта шукає запис CVE у NVD CVE API 2.0 (або читає локальну
відповідь), застосовує правило варіанта до оцінки CVSS v3.1 і друкує JSON-звіт.

## Варіант 14

Номер варіанта береться з `shared/student.py` (`VARIANT_NUMBER = 14`).

Правило: `score >= 6.0` і `cvssData.availabilityImpact == "LOW"` в одній і тій
самій вибраній оцінці CVSS v3.1 (низький вплив на доступність).

## Встановлення

З кореня репозиторію, у віртуальному середовищі з Python 3.12+:

```powershell
python -m venv .venv
.venv\Scripts\activate          # Linux/macOS: source .venv/bin/activate
python -m pip install -r requirements.txt
```

## Запуск

Локальний режим (без мережі, синтетичний запис):

```powershell
python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
```

Запит до NVD (лише поодинокі ручні запити):

```powershell
python -m labs.lab04.main --cve CVE-2021-44228
```

Ключ NVD необов'язковий. Якщо змінна середовища `NVD_API_KEY` непорожня,
її значення передається в заголовку `apiKey` (не в URL). Ключ не зберігайте
у файлах проєкту.

Коди завершення: `0` — звіт сформовано (зокрема `not_found`,
`insufficient_data`), `1` — помилка отримання, читання чи перевірки даних,
`2` — неправильні аргументи або номер варіанта.

## Формат звіту

Один JSON-об'єкт у stdout з ключами: `cve_id`, `variant`, `description`,
`vuln_status`, `cvss_version`, `score`, `score_source`, `vector`,
`rule` (`threshold`, `field`, `expected`), `observed`, `decision`.

`decision`: `not_found`, `rejected`, `insufficient_data`, `review`, `other`.
Для синтетичного запису у варіанті 14 очікується `other`
(`availabilityImpact = HIGH`).

## Перевірка

```powershell
python -m pytest labs/lab04/tests -q
ruff check labs/lab04
ruff format --check labs/lab04
```

Тести не звертаються до мережі: `tests/conftest.py` забороняє справжні
запити Requests і прибирає змінну `NVD_API_KEY` перед кожним тестом.
