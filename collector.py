
import os
import time
from collections import defaultdict

import psutil

from config import IS_WINDOWS
from models import ProcessInfo


class ProcessCollector:
    """Сбор информации о процессах (Windows и Linux)."""

    def __init__(self):
        self._cpu_initialized = set()

        # В Linux без root сокеты видны только у процессов самого
        # пользователя. В Windows psutil отдаёт общий список соединений.
        self._euid = getattr(os, "geteuid", lambda: None)()

    def _network_visible(self, uids):
        """
        Показывает, можно ли доверять сведениям о TCP-соединениях
        конкретного процесса. Если нельзя, данные считаются
        недоступными, а не «соединений нет».
        """
        if self._euid is None or self._euid == 0:
            return True

        if uids is None:
            return False

        return uids.real == self._euid

    @staticmethod
    def _safe_call(function):
        try:
            return function()
        except (
            psutil.NoSuchProcess,
            psutil.AccessDenied,
            psutil.ZombieProcess,
            OSError,
        ):
            return None

    @staticmethod
    def _collect_network():
        connections_by_pid = defaultdict(set)

        try:
            connections = psutil.net_connections(kind="tcp")

            for connection in connections:
                if connection.pid is None:
                    continue

                remote_address = connection.raddr

                if not remote_address:
                    continue

                remote_ip = getattr(remote_address, "ip", None)

                if remote_ip is None:
                    try:
                        remote_ip = remote_address[0]
                    except (IndexError, TypeError):
                        continue

                if remote_ip:
                    connections_by_pid[connection.pid].add(
                        str(remote_ip)
                    )

            return connections_by_pid, True

        except (psutil.Error, OSError, NotImplementedError):
            return connections_by_pid, False

    def collect_processes(self):
        network_by_pid, network_available = self._collect_network()

        processes = []
        names_by_pid = {}
        next_cpu_initialized = set()

        collected_at = time.time()

        attributes = [
            "pid",
            "name",
            "ppid",
            "exe",
            "create_time",
            "status",
            "memory_info",
        ]

        if not IS_WINDOWS:
            attributes.append("uids")

        for process in psutil.process_iter(
            attrs=attributes,
            ad_value=None,
        ):
            info = process.info
            pid = info.get("pid")

            if pid is None:
                continue

            name = info.get("name") or f"Unknown_{pid}"
            ppid = info.get("ppid")
            exe = info.get("exe")
            create_time = info.get("create_time")
            status = info.get("status")

            identity = (pid, create_time)

            cpu_raw = self._safe_call(
                lambda: process.cpu_percent(interval=None)
            )

            # System Idle Process не участвует в анализе CPU.
            if pid == 0:
                cpu_percent = None

            elif identity in self._cpu_initialized:
                cpu_percent = cpu_raw

                if cpu_raw is not None:
                    next_cpu_initialized.add(identity)

            else:
                cpu_percent = None

                if cpu_raw is not None:
                    next_cpu_initialized.add(identity)

            process_network_available = (
                network_available
                and self._network_visible(info.get("uids"))
            )

            memory_info = info.get("memory_info")

            memory_rss = (
                getattr(memory_info, "rss", None)
                if memory_info is not None
                else None
            )

            memory_percent = self._safe_call(
                process.memory_percent
            )

            process_info = ProcessInfo(
                pid=pid,
                name=name,
                ppid=ppid,
                parent_name=None,
                exe=exe,
                cpu_percent=cpu_percent,
                memory_percent=memory_percent,
                memory_rss=memory_rss,
                create_time=create_time,
                status=status,
                network_ips=tuple(
                    sorted(network_by_pid.get(pid, set()))
                ),
                network_available=process_network_available,
                collected_at=collected_at,
            )

            processes.append(process_info)
            names_by_pid[pid] = name

        for process in processes:
            if process.ppid is not None:
                process.parent_name = names_by_pid.get(
                    process.ppid
                )

        self._cpu_initialized = next_cpu_initialized

        return sorted(processes, key=lambda item: item.pid)
