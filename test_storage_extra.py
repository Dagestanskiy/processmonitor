"""
Проверка профилей правил для Windows и Linux.

Оба профиля проверяются на любой ОС: пути Windows обрабатываются модулем
ntpath, пути Linux — posixpath, поэтому тест можно запускать и там, и там.
"""

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from analyzer import ProcessAnalyzer
from config import linux_profile, windows_profile
from models import ProcessInfo


def make_process(name, exe=None, parent_name=None, cpu=None,
                 network_ips=(), network_available=True, pid=2000):
    return ProcessInfo(
        pid=pid,
        name=name,
        ppid=4,
        parent_name=parent_name,
        exe=exe,
        cpu_percent=cpu,
        memory_percent=1.0,
        memory_rss=1024,
        create_time=1000.0,
        status="running",
        network_ips=tuple(network_ips),
        network_available=network_available,
        collected_at=1000.0,
    )


def rules(analyzer, process):
    return analyzer.analyze_process(process).triggered_rules


def check_windows():
    profile = windows_profile({
        "WINDIR": r"C:\Windows",
        "TEMP": r"C:\Users\student\AppData\Local\Temp",
    })
    a = ProcessAnalyzer(profile)
    temp = r"C:\Users\student\AppData\Local\Temp"

    result = a.analyze_process(
        make_process("svchost.exe", temp + r"\svchost.exe")
    )
    assert result.triggered_rules == ("R1", "R2") and result.score == 4

    assert rules(a, make_process(
        "svchost.exe", r"C:\Windows\System32\svchost.exe")) == ()
    # Имена и пути в Windows не зависят от регистра.
    assert rules(a, make_process(
        "SVCHOST.EXE", r"c:\windows\system32\SVCHOST.EXE")) == ()
    assert rules(a, make_process(
        "explorer.exe", r"C:\Windows\explorer.exe")) == ()
    assert rules(a, make_process(
        "explorer.exe", r"C:\Users\Public\explorer.exe")) == ("R2",)
    assert rules(a, make_process(
        "svchost.exe", r"C:\Users\Public\svchost.exe")) == ("R2",)

    result = a.analyze_process(make_process(
        "PowerShell.EXE", parent_name="EXCEL.EXE"))
    assert result.triggered_rules == ("R3",) and result.score == 3

    result = a.analyze_process(make_process(
        "cmd.exe", temp + r"\cmd.exe", parent_name="winword.exe"))
    assert result.score == 5 and result.suspicious

    result = a.analyze_process(make_process(
        "svchost.exe", r"C:\Users\Public\svchost.exe",
        parent_name="excel.exe"))
    # svchost не интерпретатор, R3 не сработает; R2 один — 4 балла.
    assert result.score == 4 and not result.suspicious

    # Путь неизвестен — расположение не считается нарушенным.
    assert rules(a, make_process("svchost.exe", exe=None)) == ()
    print("[OK] Профиль Windows: R1–R3, регистр, explorer.exe, неизвестный путь")


def check_linux():
    profile = linux_profile({"TMPDIR": "/home/student/tmp"})
    a = ProcessAnalyzer(profile)

    result = a.analyze_process(make_process("sshd", "/tmp/sshd"))
    assert result.triggered_rules == ("R1", "R2") and result.score == 4

    assert rules(a, make_process("sshd", "/usr/sbin/sshd")) == ()
    assert rules(a, make_process(
        "systemd", "/usr/lib/systemd/systemd")) == ()
    assert rules(a, make_process("sshd", "/home/student/sshd")) == ("R2",)
    # Удалённый после обновления пакета файл — всё ещё системный каталог.
    assert rules(a, make_process(
        "sshd", "/usr/sbin/sshd (deleted)")) == ()
    # Регистр в Linux значим.
    assert rules(a, make_process("SSHD", "/home/student/SSHD")) == ()
    assert rules(a, make_process("NetworkManager", "/opt/x/NetworkManager")) == ("R2",)

    for path, expected in (
        ("/var/tmp/payload", ("R1",)),
        ("/dev/shm/payload", ("R1",)),
        ("/home/student/tmp/payload", ("R1",)),
        ("/tmpfoo/payload", ()),
        ("/usr/bin/payload", ()),
    ):
        assert rules(a, make_process("payload", path)) == expected, path

    # R3: версия интерпретатора в имени не мешает.
    for child in ("bash", "sh", "python3", "python3.11", "perl"):
        assert rules(a, make_process(
            child, parent_name="soffice.bin")) == ("R3",), child
    assert rules(a, make_process("bash", parent_name="firefox")) == ()
    assert rules(a, make_process("soffice.bin", parent_name="bash")) == ()

    result = a.analyze_process(make_process(
        "bash", "/tmp/bash", parent_name="soffice.bin"))
    assert result.score == 5 and result.suspicious

    result = a.analyze_process(make_process(
        "sshd", "/opt/x/sshd", parent_name=None,
        network_ips=("198.51.100.7",)))
    assert result.score == 5 and result.suspicious  # R2 + R5

    # Путь неизвестен (нет прав) — R2 не срабатывает.
    assert rules(a, make_process("sshd", exe=None)) == ()
    print("[OK] Профиль Linux: R1–R3, регистр, (deleted), версии интерпретаторов")


def check_common_rules():
    for profile in (windows_profile({"WINDIR": r"C:\Windows"}), linux_profile({})):
        a = ProcessAnalyzer(profile)

        assert rules(a, make_process(
            "x", network_ips=("127.0.0.1", "::1"))) == ()
        assert rules(a, make_process(
            "x", network_ips=("8.8.8.8",))) == ("R5",)
        assert rules(a, make_process(
            "x", network_ips=("fe80::1%eth0", "2001:db8::1"))) == ("R5",)
        # Данные недоступны — R5 не срабатывает.
        assert rules(a, make_process(
            "x", network_ips=("8.8.8.8",), network_available=False)) == ()

        # R4: None сбрасывает серию, три подряд — срабатывание.
        p = make_process("busy", cpu=95.0, pid=3000)
        assert "R4" not in rules(a, p)
        assert "R4" not in rules(a, p)
        assert "R4" in rules(a, p)
        assert "R4" not in rules(a, make_process("busy", cpu=None, pid=3000))
        assert "R4" not in rules(a, p)
    print("[OK] R4 и R5 одинаково работают в обоих профилях")


def main():
    print("=== ПРОВЕРКА ПРОФИЛЕЙ WINDOWS И LINUX ===")
    check_windows()
    check_linux()
    check_common_rules()
    print("\nВсе проверки профилей успешно пройдены!")


if __name__ == "__main__":
    main()
