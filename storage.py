
import csv
import sqlite3
from pathlib import Path
from datetime import datetime

import config
from models import AnalysisResult

NO_DATA = "Нет данных"


class EventStorage:
    """Хранение и экспорт предупреждений системы."""

    def __init__(self, database_path=None):
        # По умолчанию база лежит в пользовательском каталоге данных ОС
        # (см. config.get_database_path).
        self.database_path = (
            Path(database_path)
            if database_path
            else config.get_database_path()
        )

        config.ensure_dir(self.database_path.parent)

        self._active_events = {}

        self._initialize_database()

        # При запуске через sudo файл базы остаётся у обычного пользователя.
        config.hand_over(self.database_path)

    def _connect(self):
        """Создаёт соединение с базой данных."""
        return sqlite3.connect(self.database_path)

    def _initialize_database(self):
        """Создаёт таблицу событий, если её ещё нет."""
        connection = self._connect()

        try:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    pid INTEGER NOT NULL,
                    process_name TEXT NOT NULL,
                    score INTEGER NOT NULL,
                    rules TEXT NOT NULL,
                    reasons TEXT NOT NULL,
                    detected_at TEXT NOT NULL
                )
                """
            )

            connection.commit()

        finally:
            connection.close()

    @staticmethod
    def _identity(result):
        """
        Определяет идентификатор процесса: PID + время создания.

        Это защищает от повторного использования PID. Если время создания
        получить не удалось, дополнительно используется имя процесса.
        """
        if result.create_time is not None:
            return (result.pid, result.create_time)

        return (result.pid, None, result.process_name)

    @staticmethod
    def _signature(result):
        """Формирует подпись текущего предупреждения."""
        return (
            result.score,
            result.triggered_rules,
            result.reasons,
        )

    def save_warning(self, result: AnalysisResult):
        """
        Сохраняет предупреждение.

        Повторное идентичное предупреждение не записывается.
        Если оценка или причины изменились, создаётся новая запись.
        """

        if not result.suspicious:
            return False

        identity = self._identity(result)
        signature = self._signature(result)

        if self._active_events.get(identity) == signature:
            return False

        detected_at = datetime.fromtimestamp(
            result.analyzed_at
        ).astimezone().isoformat(timespec="seconds")

        connection = self._connect()

        try:
            connection.execute(
                """
                INSERT INTO events (
                    pid,
                    process_name,
                    score,
                    rules,
                    reasons,
                    detected_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    result.pid,
                    result.process_name,
                    result.score,
                    ", ".join(result.triggered_rules),
                    " | ".join(result.reasons),
                    detected_at,
                ),
            )

            connection.commit()

        finally:
            connection.close()

        self._active_events[identity] = signature

        return True

    def update_active_events(self, results):
        """
        Обновляет список активных предупреждений.

        Если процесс перестал соответствовать порогу,
        его предупреждение удаляется из списка активных.
        """

        current_suspicious = {}

        for result in results:
            if result.suspicious:
                current_suspicious[self._identity(result)] = (
                    self._signature(result)
                )

        for identity in list(self._active_events):
            if identity not in current_suspicious:
                del self._active_events[identity]

        for result in results:
            self.save_warning(result)

    def get_events(self, limit=100):
        """Получает последние записи из журнала."""

        connection = self._connect()

        try:
            connection.row_factory = sqlite3.Row

            rows = connection.execute(
                """
                SELECT *
                FROM events
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()

            return [dict(row) for row in rows]

        finally:
            connection.close()

    def export_csv(self, output_path=None):
        """Экспортирует журнал событий в CSV."""

        if output_path is None:
            export_dir = config.ensure_dir(
                config.get_exports_dir()
            )

            timestamp = datetime.now().strftime(
                "%Y%m%d_%H%M%S"
            )

            output_path = (
                export_dir / f"events_{timestamp}.csv"
            )

        output_path = Path(output_path)

        config.ensure_dir(output_path.parent)

        events = self.get_events(limit=100000)

        columns = [
            "id",
            "pid",
            "process_name",
            "score",
            "rules",
            "reasons",
            "detected_at",
        ]

        self._write_csv(output_path, columns, events)

        return output_path

    @staticmethod
    def _write_csv(output_path, columns, rows):
        """Записывает CSV: разделитель ';', UTF-8 с BOM (для Excel)."""
        with output_path.open(
            "w",
            newline="",
            encoding="utf-8-sig",
        ) as file:

            writer = csv.DictWriter(
                file,
                fieldnames=columns,
                delimiter=";",
            )

            writer.writeheader()
            writer.writerows(rows)

        config.hand_over(output_path)

    @staticmethod
    def _format_time(timestamp):
        return config.format_time(timestamp, no_data=NO_DATA)

    def export_processes_csv(self, processes, results, output_path=None):
        """
        Экспортирует снимок ВСЕХ процессов с результатами анализа.

        Это отдельная функция: журнал предупреждений (export_csv)
        по-прежнему содержит только события с S >= 5.

        processes — список ProcessInfo; results — словарь {pid: AnalysisResult}
        или список AnalysisResult.
        """

        if not isinstance(results, dict):
            results = {result.pid: result for result in results}

        if output_path is None:
            export_dir = config.ensure_dir(
                config.get_exports_dir()
            )

            timestamp = datetime.now().strftime(
                "%Y%m%d_%H%M%S"
            )

            output_path = (
                export_dir / f"processes_{timestamp}.csv"
            )

        output_path = Path(output_path)

        config.ensure_dir(output_path.parent)

        columns = [
            "pid",
            "name",
            "ppid",
            "parent_name",
            "exe",
            "cpu_percent",
            "memory_percent",
            "memory_rss",
            "create_time",
            "status",
            "tcp_remote_ips",
            "score",
            "suspicious",
            "rules",
            "reasons",
            "collected_at",
        ]

        def value(item):
            return NO_DATA if item is None else item

        rows = []

        for process in sorted(processes, key=lambda item: item.pid):
            result = results.get(process.pid)

            if process.network_available:
                network_text = ", ".join(process.network_ips)
            else:
                network_text = NO_DATA

            rows.append({
                "pid": process.pid,
                "name": process.name,
                "ppid": value(process.ppid),
                "parent_name": value(process.parent_name),
                "exe": value(process.exe),
                "cpu_percent": (
                    NO_DATA
                    if process.cpu_percent is None
                    else f"{process.cpu_percent:.1f}"
                ),
                "memory_percent": (
                    NO_DATA
                    if process.memory_percent is None
                    else f"{process.memory_percent:.2f}"
                ),
                "memory_rss": value(process.memory_rss),
                "create_time": self._format_time(
                    process.create_time
                ),
                "status": value(process.status),
                "tcp_remote_ips": network_text,
                "score": result.score if result else NO_DATA,
                "suspicious": (
                    NO_DATA
                    if result is None
                    else ("да" if result.suspicious else "нет")
                ),
                "rules": (
                    ", ".join(result.triggered_rules)
                    if result
                    else NO_DATA
                ),
                "reasons": (
                    " | ".join(result.reasons)
                    if result
                    else NO_DATA
                ),
                "collected_at": self._format_time(
                    process.collected_at
                ),
            })

        self._write_csv(output_path, columns, rows)

        return output_path
