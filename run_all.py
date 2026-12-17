
import sys
import time
import statistics
import platform
import csv

from pathlib import Path
from datetime import datetime

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

import config
from collector import ProcessCollector
from analyzer import ProcessAnalyzer


MEASUREMENTS = 30
PAUSE_BETWEEN_MEASUREMENTS = 1


def print_statistics(title, values):
    print(f"\n{title}")
    print(f"  Среднее: {statistics.mean(values):.4f} сек.")
    print(f"  Медиана: {statistics.median(values):.4f} сек.")
    print(f"  Минимум: {min(values):.4f} сек.")
    print(f"  Максимум: {max(values):.4f} сек.")


def save_results(rows):
    export_dir = config.ensure_dir(config.get_exports_dir())

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    output_path = export_dir / f"performance_{timestamp}.csv"

    columns = [
        "measurement",
        "process_count",
        "suspicious_count",
        "collection_seconds",
        "analysis_seconds",
        "total_seconds",
    ]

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

    return output_path


def main():
    collector = ProcessCollector()
    analyzer = ProcessAnalyzer()

    collection_times = []
    analysis_times = []
    total_times = []
    process_counts = []

    rows = []

    print("=== ТЕСТ ПРОИЗВОДИТЕЛЬНОСТИ PROCESSMONITOR ===")
    print(f"Операционная система: {platform.platform()}")
    print(f"Количество измерений: {MEASUREMENTS}")
    print(
        "Пауза между измерениями: "
        f"{PAUSE_BETWEEN_MEASUREMENTS} сек."
    )

    print("\nПодготовка измерений...")

    # Первый сбор используется для инициализации CPU-измерений.
    collector.collect_processes()

    print("Начинаем измерения...\n")

    for number in range(1, MEASUREMENTS + 1):
        cycle_start = time.perf_counter()

        collection_start = time.perf_counter()
        processes = collector.collect_processes()
        collection_end = time.perf_counter()

        analysis_start = time.perf_counter()
        results = analyzer.analyze_all(processes)
        analysis_end = time.perf_counter()

        cycle_end = time.perf_counter()

        collection_duration = (
            collection_end - collection_start
        )

        analysis_duration = (
            analysis_end - analysis_start
        )

        total_duration = cycle_end - cycle_start

        suspicious_count = sum(
            1
            for result in results
            if result.suspicious
        )

        process_count = len(processes)

        collection_times.append(collection_duration)
        analysis_times.append(analysis_duration)
        total_times.append(total_duration)
        process_counts.append(process_count)

        rows.append({
            "measurement": number,
            "process_count": process_count,
            "suspicious_count": suspicious_count,
            "collection_seconds": round(
                collection_duration, 6
            ),
            "analysis_seconds": round(
                analysis_duration, 6
            ),
            "total_seconds": round(
                total_duration, 6
            ),
        })

        print(
            f"Измерение {number:02d}: "
            f"процессов={process_count}, "
            f"подозрительных={suspicious_count}, "
            f"сбор={collection_duration:.4f} сек., "
            f"анализ={analysis_duration:.4f} сек., "
            f"цикл={total_duration:.4f} сек."
        )

        if number < MEASUREMENTS:
            time.sleep(PAUSE_BETWEEN_MEASUREMENTS)

    print("\n=== ИТОГОВЫЕ РЕЗУЛЬТАТЫ ===")

    print(
        "\nКоличество процессов:"
        f"\n  Среднее: {statistics.mean(process_counts):.1f}"
        f"\n  Минимум: {min(process_counts)}"
        f"\n  Максимум: {max(process_counts)}"
    )

    print_statistics(
        "Время сбора процессов:",
        collection_times,
    )

    print_statistics(
        "Время анализа процессов:",
        analysis_times,
    )

    print_statistics(
        "Общее время цикла:",
        total_times,
    )

    output_path = save_results(rows)

    print("\n=== СОХРАНЕНИЕ РЕЗУЛЬТАТОВ ===")
    print("[OK] Все измерения сохранены в CSV.")
    print(f"Файл: {output_path}")

    print("\nТест завершён успешно.")


if __name__ == "__main__":
    main()
