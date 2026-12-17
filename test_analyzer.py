import sys
from pathlib import Path
import time

# Добавляем корневую папку проекта в пути поиска модулей.
PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from collector import ProcessCollector


def main():
    collector = ProcessCollector()

    print("Первый сбор данных...")
    first = collector.collect_processes()

    print("Найдено процессов:", len(first))

    print("\nОжидание следующего измерения...")
    time.sleep(1.5)

    print("\nВторой сбор данных...")
    processes = collector.collect_processes()

    print("Найдено процессов:", len(processes))

    print("\nПервые 10 процессов:")
    print("-" * 100)

    for process in processes[:10]:
        cpu = (
            "Нет данных"
            if process.cpu_percent is None
            else f"{process.cpu_percent:.1f}%"
        )

        memory = (
            "Нет данных"
            if process.memory_percent is None
            else f"{process.memory_percent:.2f}%"
        )

        print(
            f"PID: {process.pid:<7} "
            f"Имя: {process.name:<25.25} "
            f"CPU: {cpu:<12} "
            f"RAM: {memory}"
        )

    print("-" * 100)

    available = sum(
        1 for process in processes if process.network_available
    )

    print(
        "Сведения о TCP-соединениях доступны для процессов:",
        f"{available} из {len(processes)}",
    )
    print("\nПроверка завершена.")


if __name__ == "__main__":
    main()
