import sys
import tempfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from models import AnalysisResult
from storage import EventStorage


def main():
    with tempfile.TemporaryDirectory() as temp_dir:
        database = Path(temp_dir) / "test.db"

        storage = EventStorage(database)

        result = AnalysisResult(
            pid=1234,
            process_name="test.exe",
            score=5,
            suspicious=True,
            triggered_rules=("R1", "R3"),
            reasons=(
                "Запуск из временного каталога",
                "Офисное приложение запустило интерпретатор",
            ),
            analyzed_at=1765000000.0,
        )

        # Первое предупреждение должно сохраниться.
        saved_first = storage.save_warning(result)
        assert saved_first is True

        # Повторное идентичное предупреждение не должно дублироваться.
        saved_second = storage.save_warning(result)
        assert saved_second is False

        events = storage.get_events()

        assert len(events) == 1
        assert events[0]["pid"] == 1234
        assert events[0]["score"] == 5

        print("[OK] Событие записано в SQLite")
        print("[OK] Дублирующиеся предупреждения не создаются")
        print("[OK] Данные корректно читаются из базы")

        # Проверяем экспорт CSV.
        csv_path = Path(temp_dir) / "events.csv"

        exported = storage.export_csv(csv_path)

        assert exported.exists()
        assert exported.stat().st_size > 0

        print("[OK] Экспорт CSV выполнен")

    print("\nВсе проверки хранилища успешно пройдены!")


if __name__ == "__main__":
    main()
