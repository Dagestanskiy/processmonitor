import ipaddress
import time

from config import get_profile
from models import AnalysisResult


class ProcessAnalyzer:
    """
    Анализ процессов по правилам R1–R5.

    Сами правила, веса, формула S и порог S >= 5 одинаковы для всех ОС.
    От операционной системы зависят только наборы имён и каталогов
    для R1–R3 — они берутся из профиля (см. config.py).
    """

    def __init__(self, profile=None):
        self.profile = profile if profile is not None else get_profile()

        self._cpu_streaks = {}
        self._temp_paths = self._normalize_dirs(self.profile.temp_dirs)
        self._system_paths = self._normalize_dirs(self.profile.system_dirs)
        self._special_paths = {
            name: self._normalize_dirs(directories)
            for name, directories
            in self.profile.special_system_dirs.items()
        }

    # ------------------------------------------------------------------
    # Работа с путями
    # ------------------------------------------------------------------

    def _normalize(self, path):
        pathmod = self.profile.pathmod

        return pathmod.normcase(pathmod.abspath(path))

    def _normalize_dir(self, directory):
        """
        Приводит настроенный каталог к единому виду. realpath раскрывает
        короткие имена Windows (C:\\Users\\ALEKSA~1) и ссылки Linux, чтобы
        каталог совпадал с путём, который сообщает система.
        """
        pathmod = self.profile.pathmod

        try:
            resolved = pathmod.realpath(directory)
        except (OSError, ValueError):
            resolved = directory

        return pathmod.normcase(pathmod.abspath(resolved))

    def _normalize_dirs(self, directories):
        return tuple(self._normalize_dir(directory) for directory in directories)

    def _is_inside(self, path, directories):
        """Проверяет, находится ли файл внутри одного из каталогов."""
        if not path:
            return False

        pathmod = self.profile.pathmod
        normalized = self._normalize(path)

        for directory in directories:
            try:
                if pathmod.commonpath(
                    [normalized, directory]
                ) == directory:
                    return True

            except (ValueError, OSError):
                continue

        return False

    # ------------------------------------------------------------------
    # Правила
    # ------------------------------------------------------------------

    def _check_r1(self, process):
        """R1: запуск исполняемого файла из временного каталога."""
        return self._is_inside(
            process.exe,
            self._temp_paths,
        )

    def _check_r2(self, process):
        """
        R2: системоподобное имя процесса вне разрешённого
        системного расположения.
        """

        name = self.profile.normalize_name(process.name)

        if name not in self.profile.system_like_names:
            return False

        # Если путь к файлу получить не удалось (например, нет прав
        # на чужой процесс), расположение неизвестно: правило не
        # срабатывает, а не считается нарушенным.
        if not process.exe:
            return False

        # Часть системных процессов штатно лежит не в основных каталогах
        # (в Windows explorer.exe находится прямо в каталоге Windows).
        allowed_paths = self._special_paths.get(
            name,
            self._system_paths,
        )

        return not self._is_inside(
            process.exe,
            allowed_paths,
        )

    def _check_r3(self, process):
        """R3: офисное приложение запустило интерпретатор команд."""
        parent = self.profile.normalize_name(process.parent_name)
        child = self.profile.normalize_name(process.name)

        return (
            parent in self.profile.office_names
            and child in self.profile.interpreter_names
        )

    def _check_r4(self, process):
        """
        R4: загрузка CPU не ниже 80% в трёх
        последовательных измерениях.
        """

        identity = (
            process.pid,
            process.create_time,
        )

        if process.cpu_percent is None:
            self._cpu_streaks[identity] = 0
            return False

        if process.cpu_percent >= 80.0:
            self._cpu_streaks[identity] = (
                self._cpu_streaks.get(identity, 0) + 1
            )
        else:
            self._cpu_streaks[identity] = 0

        return self._cpu_streaks[identity] >= 3

    @staticmethod
    def _check_r5(process):
        """
        R5: наличие TCP-соединения за пределами loopback.
        """

        # System Idle Process (Windows) не является обычным процессом,
        # поэтому не участвует в проверке сетевых соединений.
        if process.pid == 0:
            return False

        # Если сведения о соединениях недоступны,
        # отсутствие соединений не предполагается.
        if not process.network_available:
            return False

        for address in process.network_ips:
            try:
                ip = ipaddress.ip_address(
                    address.split("%")[0]
                )

                if not ip.is_loopback:
                    return True

            except ValueError:
                continue

        return False

    # ------------------------------------------------------------------
    # Итоговая оценка
    # ------------------------------------------------------------------

    def analyze_process(self, process):
        """Проверяет один процесс по всем пяти правилам."""

        r1 = self._check_r1(process)
        r2 = self._check_r2(process)
        r3 = self._check_r3(process)
        r4 = self._check_r4(process)
        r5 = self._check_r5(process)

        # R1 и R2 объединяются через максимум,
        # а не суммируются.
        score = (
            max(
                2 if r1 else 0,
                4 if r2 else 0,
            )
            + (3 if r3 else 0)
            + (1 if r4 else 0)
            + (1 if r5 else 0)
        )

        rules = []
        reasons = []

        if r1:
            rules.append("R1")
            reasons.append(
                "Исполняемый файл запущен из временного каталога"
            )

        if r2:
            rules.append("R2")
            reasons.append(
                "Системоподобное имя процесса вне системного каталога"
            )

        if r3:
            rules.append("R3")
            reasons.append(
                "Офисное приложение запустило командный интерпретатор"
            )

        if r4:
            rules.append("R4")
            reasons.append(
                "Загрузка CPU не ниже 80% "
                "в трёх последовательных измерениях"
            )

        if r5:
            rules.append("R5")
            reasons.append(
                "Обнаружено TCP-соединение за пределы loopback"
            )

        return AnalysisResult(
            pid=process.pid,
            process_name=process.name,
            score=score,
            suspicious=score >= 5,
            triggered_rules=tuple(rules),
            reasons=tuple(reasons),
            analyzed_at=time.time(),
            create_time=process.create_time,
        )

    def analyze_all(self, processes):
        """Анализирует список процессов."""

        current_identities = {
            (process.pid, process.create_time)
            for process in processes
        }

        # Удаляем историю CPU процессов,
        # которых больше нет в текущем списке.
        self._cpu_streaks = {
            identity: count
            for identity, count in self._cpu_streaks.items()
            if identity in current_identities
        }

        return [
            self.analyze_process(process)
            for process in processes
        ]
