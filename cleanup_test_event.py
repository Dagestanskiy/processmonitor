"""Проверка create_time в ключе дедупликации, экспорта всех процессов и каталогов."""

import csv
import os
import sys
import tempfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

import config
from analyzer import ProcessAnalyzer
from models import AnalysisResult, ProcessInfo
from storage import EventStorage


def make_result(pid=4321, create_time=100.0, score=5, name="test"):
    return AnalysisResult(
        pid=pid,
        process_name=name,
        score=score,
        suspicious=True,
        triggered_rules=("R1", "R3"),
        reasons=("a", "b"),
        analyzed_at=1765000000.0,
        create_time=create_time,
    )


def check_identity(temp_dir):
    storage = EventStorage(Path(temp_dir) / "identity.db")

    assert storage.save_warning(make_result(create_time=100.0)) is True
    assert storage.save_warning(make_result(create_time=100.0)) is False

    # Тот же PID, но другой процесс (PID переиспользован).
    assert storage.save_warning(make_result(create_time=200.0)) is True
    assert len(storage.get_events()) == 2

    # Без времени создания в ключ входит имя процесса.
    assert storage.save_warning(make_result(create_time=None, name="a")) is True
    assert storage.save_warning(make_result(create_time=None, name="a")) is False
    assert storage.save_warning(make_result(create_time=None, name="b")) is True

    # Колонки журнала не изменились.
    out = storage.export_csv(Path(temp_dir) / "events.csv")
    header = out.read_text(encoding="utf-8-sig").splitlines()[0]
    assert header == "id;pid;process_name;score;rules;reasons;detected_at"
    print("[OK] Ключ дедупликации: PID + время создания; формат журнала прежний")


def check_export_all(temp_dir):
    storage = EventStorage(Path(temp_dir) / "all.db")
    analyzer = ProcessAnalyzer()

    def proc(pid, name, **kw):
        data = dict(
            pid=pid, name=name, ppid=1, parent_name="init", exe=None,
            cpu_percent=None, memory_percent=0.5, memory_rss=2048,
            create_time=1000.0 + pid, status="running", network_ips=(),
            network_available=True, collected_at=1765000000.0,
        )
        data.update(kw)
        return ProcessInfo(**data)

    processes = [
        proc(20, "ok_process", exe="/usr/bin/ok", network_ips=("8.8.8.8",)),
        proc(10, "no_data", network_available=False),
        # Время создания 0 и отрицательное: в Windows так бывает у
        # системных процессов; раньше это вызывало OSError (errno 22).
        proc(0, "zero_time", create_time=0.0),
        proc(5, "negative_time", create_time=-5.0),
        proc(6, "none_time", create_time=None),
    ]
    results = analyzer.analyze_all(processes)

    out = storage.export_processes_csv(
        processes, results, Path(temp_dir) / "sub" / "processes.csv"
    )
    assert out.exists()

    with out.open(encoding="utf-8-sig", newline="") as file:
        rows = list(csv.DictReader(file, delimiter=";"))

    assert [row["pid"] for row in rows] == ["0", "5", "6", "10", "20"]
    by_pid = {row["pid"]: row for row in rows}
    for pid in ("0", "5", "6"):
        assert by_pid[pid]["create_time"] == "Нет данных", pid
    assert by_pid["10"]["create_time"] != "Нет данных"  # обычное значение
    assert config.format_time(1020.0) != "Нет данных"   # начало эпохи, но > 0
    assert config.format_time(0.0, "%H") == "Нет данных"
    rows = [by_pid["10"], by_pid["20"]]
    assert rows[0]["exe"] == "Нет данных"
    assert rows[0]["cpu_percent"] == "Нет данных"
    assert rows[0]["tcp_remote_ips"] == "Нет данных"
    assert rows[1]["tcp_remote_ips"] == "8.8.8.8"
    assert rows[1]["rules"] == "R5" and rows[1]["score"] == "1"
    assert rows[1]["suspicious"] == "нет"
    assert len(storage.get_events()) == 0  # журнал не затронут
    print("[OK] Экспорт всех процессов: колонки, «Нет данных», журнал не затронут")


def check_paths(temp_dir):
    old = os.environ.get(config.HOME_OVERRIDE_VARIABLE)
    os.environ[config.HOME_OVERRIDE_VARIABLE] = str(Path(temp_dir) / "home")

    try:
        assert config.get_data_dir() == Path(temp_dir) / "home"
        assert config.get_database_path().name == "monitor.db"
        storage = EventStorage()  # путь по умолчанию
        assert storage.database_path.parent == Path(temp_dir) / "home"
        assert storage.database_path.exists()
        out = storage.export_csv()
        assert out.parent == config.get_exports_dir() and out.exists()
    finally:
        if old is None:
            os.environ.pop(config.HOME_OVERRIDE_VARIABLE, None)
        else:
            os.environ[config.HOME_OVERRIDE_VARIABLE] = old

    # Без переопределения каталог лежит в пользовательской области ОС.
    saved = os.environ.pop(config.HOME_OVERRIDE_VARIABLE, None)
    try:
        data_dir = str(config.get_data_dir())
    finally:
        if saved is not None:
            os.environ[config.HOME_OVERRIDE_VARIABLE] = saved
    if config.IS_WINDOWS:
        assert data_dir.endswith("ProcessMonitor")
    else:
        assert data_dir.endswith("processmonitor")
    print(f"[OK] Каталог данных ОС: {data_dir}")


def main():
    print("=== ПРОВЕРКА ХРАНИЛИЩА И КАТАЛОГОВ ===")
    with tempfile.TemporaryDirectory() as temp_dir:
        check_identity(temp_dir)
        check_export_all(temp_dir)
        check_paths(temp_dir)
    print("\nВсе дополнительные проверки хранилища успешно пройдены!")


if __name__ == "__main__":
    main()
