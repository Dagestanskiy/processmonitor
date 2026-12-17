"""
Настройки ProcessMonitor для Windows и Linux.

Здесь собрано всё, что зависит от операционной системы:
  * профили правил R1–R3 (списки имён и каталогов);
  * каталоги для базы данных и экспорта;
  * сведения о правах запуска (администратор / root).

Сами правила R1–R5, их веса, формула S и порог S >= 5 от ОС не зависят
и описаны в analyzer.py.
"""

from __future__ import annotations

import ntpath
import os
import posixpath
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from types import ModuleType

APP_NAME = "ProcessMonitor"

IS_WINDOWS = sys.platform.startswith("win")
IS_LINUX = sys.platform.startswith("linux")

# Переменная окружения для переопределения каталога данных
# (удобно для тестов и «портативного» запуска).
HOME_OVERRIDE_VARIABLE = "PROCESSMONITOR_HOME"


# ----------------------------------------------------------------------
# Профили правил
# ----------------------------------------------------------------------

@dataclass(frozen=True)
class DemoSamples:
    """Искусственные данные для кнопки «Проверить правила R1–R5»."""

    r1_name: str
    r1_file: str            # файл внутри временного каталога
    r2_name: str
    r2_exe: str
    r3_name: str
    r3_exe: str
    r3_parent: str
    r4_name: str
    r4_exe: str
    r5_name: str
    r5_exe: str
    combined_name: str
    combined_file: str      # файл внутри временного каталога


@dataclass(frozen=True)
class RuleProfile:
    """Наборы имён и каталогов, по которым работают правила R1–R3."""

    name: str                              # "windows" или "linux"
    pathmod: ModuleType                    # ntpath или posixpath
    fold_case: bool                        # сравнивать имена без учёта регистра
    strip_versions: bool                   # python3.11 -> python
    temp_dirs: tuple                       # R1: временные каталоги
    system_dirs: tuple                     # R2: разрешённые системные каталоги
    special_system_dirs: dict              # R2: исключения для отдельных имён
    system_like_names: frozenset           # R2: системоподобные имена
    office_names: frozenset                # R3: офисные приложения
    interpreter_names: frozenset           # R3: оболочки и интерпретаторы
    demo: DemoSamples

    _VERSIONED = re.compile(r"^(python|perl)[0-9.]+$")

    def normalize_name(self, name):
        """Приводит имя процесса к виду, в котором оно хранится в наборах."""
        text = name or ""

        if self.fold_case:
            text = text.lower()

        if self.strip_versions:
            text = self._VERSIONED.sub(r"\1", text)

        return text


def windows_profile(env=None):
    """Профиль Windows. Значения совпадают с исходной версией проекта."""
    env = os.environ if env is None else env
    windows_dir = env.get("WINDIR", r"C:\Windows")

    temp_dirs = []

    for variable in ("TEMP", "TMP"):
        value = env.get(variable)

        if value:
            temp_dirs.append(ntpath.abspath(value))

    temp_dirs.append(ntpath.join(windows_dir, "Temp"))

    system_dirs = tuple(
        ntpath.join(windows_dir, folder)
        for folder in ("System32", "SysWOW64", "WinSxS")
    )

    demo = DemoSamples(
        r1_name="demo_temp.exe",
        r1_file="processmonitor_demo.exe",
        r2_name="svchost.exe",
        r2_exe=r"C:\Users\Public\svchost.exe",
        r3_name="powershell.exe",
        r3_exe=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        r3_parent="EXCEL.EXE",
        r4_name="cpu_demo.exe",
        r4_exe=r"C:\Demo\cpu_demo.exe",
        r5_name="network_demo.exe",
        r5_exe=r"C:\Demo\network_demo.exe",
        combined_name="cmd.exe",
        combined_file="cmd.exe",
    )

    return RuleProfile(
        name="windows",
        pathmod=ntpath,
        fold_case=True,
        strip_versions=False,
        temp_dirs=tuple(temp_dirs),
        system_dirs=system_dirs,
        # explorer.exe штатно лежит прямо в каталоге Windows.
        special_system_dirs={"explorer.exe": (windows_dir,)},
        system_like_names=frozenset({
            "smss.exe",
            "csrss.exe",
            "wininit.exe",
            "winlogon.exe",
            "services.exe",
            "lsass.exe",
            "svchost.exe",
            "spoolsv.exe",
            "explorer.exe",
            "taskhostw.exe",
            "dwm.exe",
            "conhost.exe",
            "runtimebroker.exe",
        }),
        office_names=frozenset({
            "winword.exe",
            "excel.exe",
            "powerpnt.exe",
            "outlook.exe",
            "onenote.exe",
            "msaccess.exe",
        }),
        interpreter_names=frozenset({
            "cmd.exe",
            "powershell.exe",
            "pwsh.exe",
            "wscript.exe",
            "cscript.exe",
        }),
        demo=demo,
    )


def linux_profile(env=None):
    """Профиль Linux (Debian-подобные системы: Debian, Ubuntu, Kali)."""
    env = os.environ if env is None else env

    temp_dirs = ["/tmp", "/var/tmp", "/dev/shm"]

    for variable in ("TMPDIR", "TEMP", "TMP"):
        value = env.get(variable)

        if value and posixpath.isabs(value) and value not in temp_dirs:
            temp_dirs.append(value)

    demo = DemoSamples(
        r1_name="demo_temp",
        r1_file="processmonitor_demo",
        r2_name="sshd",
        r2_exe="/opt/demo/sshd",
        r3_name="bash",
        r3_exe="/usr/bin/bash",
        r3_parent="soffice.bin",
        r4_name="cpu_demo",
        r4_exe="/opt/demo/cpu_demo",
        r5_name="network_demo",
        r5_exe="/opt/demo/network_demo",
        combined_name="bash",
        combined_file="bash",
    )

    return RuleProfile(
        name="linux",
        pathmod=posixpath,
        # В Linux имена файлов различаются по регистру.
        fold_case=False,
        strip_versions=True,
        temp_dirs=tuple(temp_dirs),
        system_dirs=(
            "/usr/bin",
            "/usr/sbin",
            "/bin",
            "/sbin",
            "/usr/lib",
            "/lib",
            "/usr/libexec",
        ),
        special_system_dirs={},
        system_like_names=frozenset({
            "systemd",
            "systemd-journald",
            "systemd-logind",
            "systemd-udevd",
            "systemd-resolved",
            "systemd-networkd",
            "systemd-timesyncd",
            "init",
            "sshd",
            "cron",
            "rsyslogd",
            "dbus-daemon",
            "NetworkManager",
            "polkitd",
            "agetty",
            "login",
            "udisksd",
            "accounts-daemon",
            "gdm3",
            "lightdm",
            "wpa_supplicant",
            "avahi-daemon",
        }),
        office_names=frozenset({
            "soffice.bin",
            "soffice",
            "oosplash",
            "libreoffice",
            "onlyoffice-desktopeditors",
            "DesktopEditors",
            "wps",
            "wpp",
        }),
        interpreter_names=frozenset({
            "sh",
            "bash",
            "dash",
            "zsh",
            "ksh",
            "csh",
            "tcsh",
            "fish",
            "python",
            "perl",
        }),
        demo=demo,
    )


def get_profile():
    """Возвращает профиль правил для текущей операционной системы."""
    if IS_WINDOWS:
        return windows_profile()

    if IS_LINUX:
        return linux_profile()

    raise RuntimeError(
        "ProcessMonitor поддерживает только Windows и Linux "
        f"(обнаружена платформа: {sys.platform})."
    )


def os_label():
    """Короткое название ОС для заголовка окна."""
    if IS_WINDOWS:
        return "Windows"

    if IS_LINUX:
        return "Linux"

    return sys.platform


# ----------------------------------------------------------------------
# Время
# ----------------------------------------------------------------------

def format_time(timestamp, pattern=None, no_data="Нет данных"):
    """
    Безопасно переводит метку времени в локальное время.

    Некоторые системные процессы Windows (например, System Idle Process)
    сообщают время создания 0 или близкое к началу эпохи; прямое
    преобразование таких значений в Windows вызывает OSError (errno 22).
    Для них возвращается no_data. Без pattern результат — ISO 8601.
    """
    if timestamp is None or timestamp <= 0:
        return no_data

    try:
        moment = datetime.fromtimestamp(
            timestamp,
            tz=timezone.utc,
        ).astimezone()
    except (OSError, OverflowError, ValueError):
        return no_data

    if pattern:
        return moment.strftime(pattern)

    return moment.isoformat(timespec="seconds")


# ----------------------------------------------------------------------
# Права запуска
# ----------------------------------------------------------------------

def is_privileged():
    """True, если программа запущена от администратора (Windows) или root."""
    if IS_WINDOWS:
        try:
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False

    geteuid = getattr(os, "geteuid", None)

    return bool(geteuid is not None and geteuid() == 0)


def privilege_note():
    """Возвращает (текст, всё_в_порядке) о правах запуска для интерфейса."""
    if is_privileged():
        role = "администратор" if IS_WINDOWS else "root"
        return f"Права запуска: {role} — доступны сведения обо всех процессах", True

    if IS_WINDOWS:
        hint = "для полной картины запустите от имени администратора"
    else:
        hint = "для полной картины запустите через sudo"

    return (
        "Права запуска: обычный пользователь — часть данных о процессах "
        f"других пользователей недоступна ({hint})",
        False,
    )


# ----------------------------------------------------------------------
# Каталоги данных
# ----------------------------------------------------------------------

def _sudo_owner():
    """(uid, gid) пользователя, запустившего программу через sudo, или None."""
    geteuid = getattr(os, "geteuid", None)

    if geteuid is None or geteuid() != 0:
        return None

    try:
        return int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"])
    except (KeyError, ValueError):
        return None


def _invoking_user_home():
    """Домашний каталог пользователя; при sudo — того, кто его вызвал."""
    owner = _sudo_owner()

    if owner is not None:
        try:
            import pwd

            return Path(pwd.getpwuid(owner[0]).pw_dir)
        except (ImportError, KeyError):
            pass

    return Path.home()


def get_data_dir():
    """
    Пользовательский каталог данных программы.

    Windows: %LOCALAPPDATA%\\ProcessMonitor
    Linux:   $XDG_DATA_HOME/processmonitor или ~/.local/share/processmonitor
             (при запуске через sudo — каталог пользователя, вызвавшего sudo)
    """
    override = os.environ.get(HOME_OVERRIDE_VARIABLE)

    if override:
        return Path(override).expanduser()

    if IS_WINDOWS:
        base = os.environ.get("LOCALAPPDATA")

        if base:
            return Path(base) / APP_NAME

        return Path.home() / "AppData" / "Local" / APP_NAME

    xdg = os.environ.get("XDG_DATA_HOME")

    if xdg and os.path.isabs(xdg):
        base = Path(xdg)
    else:
        base = _invoking_user_home() / ".local" / "share"

    return base / APP_NAME.lower()


def get_database_path():
    """Путь к файлу базы данных SQLite."""
    return get_data_dir() / "monitor.db"


def get_exports_dir():
    """Каталог для CSV-файлов по умолчанию."""
    return get_data_dir() / "exports"


def hand_over(path):
    """
    При запуске через sudo передаёт файл или каталог обычному пользователю,
    чтобы данные не оказались «заперты» под root. Иначе ничего не делает.
    """
    owner = _sudo_owner()

    if owner is None:
        return

    try:
        os.chown(path, owner[0], owner[1])
    except OSError:
        pass


def ensure_dir(path):
    """Создаёт каталог; созданные при sudo каталоги отдаёт пользователю."""
    path = Path(path)
    missing = []
    current = path

    while not current.exists() and current != current.parent:
        missing.append(current)
        current = current.parent

    path.mkdir(parents=True, exist_ok=True)

    for created in missing:
        hand_over(created)

    return path
