
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from models import AnalysisResult
from storage import EventStorage


def main():
    storage = EventStorage()

    test_event = AnalysisResult(
        pid=99999,
        process_name="TEST_EXPORT_DEMO.exe",
        score=5,
        suspicious=True,
        triggered_rules=("R1", "R3"),
        reasons=(
            "Тестовый запуск из временного каталога",
            "Тестовая связь офисного приложения с интерпретатором",
        ),
        analyzed_at=__import__("time").time(),
    )

    saved = storage.save_warning(test_event)

    if not saved:
        print("[INFO] Тестовое событие уже зарегистрировано.")
    else:
        print("[OK] Тестовое событие записано в SQLite.")

    events = storage.get_events()

    test_events = [
        event
        for event in events
        if event["process_name"] == "TEST_EXPORT_DEMO.exe"
    ]

    assert test_events, "Тестовое событие не найдено в базе."

    print("[OK] Тестовое событие прочитано из SQLite.")

    csv_path = storage.export_csv()

    assert csv_path.exists()
    assert csv_path.stat().st_size > 0

    content = csv_path.read_text(encoding="utf-8-sig")

    assert "TEST_EXPORT_DEMO.exe" in content

    print("[OK] Тестовое событие найдено в CSV.")
    print(f"[OK] Файл экспорта: {csv_path}")

    print("\nПроверка экспорта успешно пройдена!")


if __name__ == "__main__":
    main()
