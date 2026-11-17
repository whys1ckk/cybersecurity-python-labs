"""Перевірки ЛР №4 для звіту: залежності, локальний запуск, pytest, Ruff, NVD.

Запуск з кореня репозиторію:
    python labs/lab04/run_checks.py

Результати зберігаються в labs/lab04/report_out/. Скрипт виконує рівно
один запит до NVD (команда з методички); ключі та заголовки не зберігаються.
"""

import datetime as dt
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / "labs" / "lab04"
OUT = LAB / "report_out"
PY = sys.executable
SHOWN_PY = "python"


def run(args: list[str], shown: str, cwd: Path = ROOT) -> str:
    """Виконати команду й повернути протокол: команда, виведення, код."""
    env = dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8")
    proc = subprocess.run(
        args,
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    lines = [f"$ {shown}"]
    if proc.stdout.strip():
        lines.append(proc.stdout.rstrip("\n"))
    if proc.stderr.strip():
        lines.append(proc.stderr.rstrip("\n"))
    lines.append(f"[код завершення: {proc.returncode}]")
    return "\n".join(lines)


def save(name: str, *parts: str) -> None:
    text = "\n\n".join(parts) + "\n"
    (OUT / name).write_text(text, encoding="utf-8")
    print(text)


def mutation_experiment() -> str:
    """Замінити >= на > у тимчасовій копії та запустити тести межі."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp_root = Path(tmp)
        shutil.copytree(ROOT / "shared", tmp_root / "shared")
        (tmp_root / "labs").mkdir()
        shutil.copy(ROOT / "labs" / "__init__.py", tmp_root / "labs" / "__init__.py")
        shutil.copytree(
            LAB,
            tmp_root / "labs" / "lab04",
            ignore=shutil.ignore_patterns("report_out", "__pycache__", ".pytest_cache"),
        )
        analysis = tmp_root / "labs" / "lab04" / "analysis.py"
        source = analysis.read_text(encoding="utf-8")
        mutated = source.replace(
            'cvss["score"] >= rule["threshold"]', 'cvss["score"] > rule["threshold"]'
        )
        if mutated == source:
            return "Умову порогу не знайдено, експеримент не виконано."
        analysis.write_text(mutated, encoding="utf-8")
        return run(
            [PY, "-m", "pytest", "labs/lab04/tests", "-q", "-p", "no:cacheprovider"],
            "python -m pytest labs/lab04/tests -q   # у копії, де >= замінено на >",
            cwd=tmp_root,
        )


def main() -> None:
    if OUT.exists():
        shutil.rmtree(OUT)
    OUT.mkdir()

    print("Встановлення залежностей...")
    subprocess.run(
        [PY, "-m", "pip", "install", "-q", "-r", "requirements.txt"],
        cwd=ROOT,
        check=False,
    )
    freeze = subprocess.run(
        [PY, "-m", "pip", "freeze"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    ).stdout
    keep = {"requests", "pytest", "ruff"}
    versions = [ln for ln in freeze.splitlines() if ln.split("==")[0].lower() in keep]
    python_version = sys.version.split()[0]
    save("versions.txt", f"Python {python_version}", "\n".join(versions))

    main_cmd = [PY, "-m", "labs.lab04.main"]
    sample = "labs/lab04/data/nvd_sample.json"
    save(
        "local_run.txt",
        run(
            [*main_cmd, "--cve", "CVE-2099-10001", "--input", sample],
            f"{SHOWN_PY} -m labs.lab04.main --cve CVE-2099-10001 --input {sample}",
        ),
    )

    broken = OUT / "_broken.json"
    broken.write_text('{"vulnerabilities": [', encoding="utf-8")
    save(
        "errors.txt",
        run(
            [*main_cmd, "--cve", "cve-2099-10001", "--input", sample],
            f"{SHOWN_PY} -m labs.lab04.main --cve cve-2099-10001 --input {sample}",
        ),
        run(
            [
                *main_cmd,
                "--cve",
                "CVE-2099-10001",
                "--input",
                "labs/lab04/data/missing.json",
            ],
            f"{SHOWN_PY} -m labs.lab04.main --cve CVE-2099-10001 "
            "--input labs/lab04/data/missing.json",
        ),
        run(
            [*main_cmd, "--cve", "CVE-2099-10001", "--input", str(broken)],
            f"{SHOWN_PY} -m labs.lab04.main --cve CVE-2099-10001 --input broken.json",
        ),
    )
    broken.unlink()

    save(
        "pytest.txt",
        run(
            [PY, "-m", "pytest", "labs/lab04/tests", "-q", "-p", "no:cacheprovider"],
            "python -m pytest labs/lab04/tests -q",
        ),
    )
    save(
        "pytest_verbose.txt",
        run(
            [PY, "-m", "pytest", "labs/lab04/tests", "-v", "-p", "no:cacheprovider"],
            "python -m pytest labs/lab04/tests -v",
        ),
    )
    save("mutation.txt", mutation_experiment())
    save(
        "ruff.txt",
        run([PY, "-m", "ruff", "check", "labs/lab04"], "ruff check labs/lab04"),
        run(
            [PY, "-m", "ruff", "format", "--check", "labs/lab04"],
            "ruff format --check labs/lab04",
        ),
    )

    started = dt.datetime.now().astimezone()
    live = run(
        [*main_cmd, "--cve", "CVE-2021-44228"],
        f"{SHOWN_PY} -m labs.lab04.main --cve CVE-2021-44228",
    )
    stamp = started.strftime("%d.%m.%Y %H:%M:%S %z")
    key_note = "задано" if os.getenv("NVD_API_KEY", "").strip() else "не задано"
    save("nvd_live.txt", f"Дата запиту: {stamp}", f"NVD_API_KEY: {key_note}", live)

    print(f"\nГотово. Результати: {OUT}")


if __name__ == "__main__":
    main()
