
import sys
from pathlib import Path
import sqlite3

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

import config

DATABASE_PATH = config.get_database_path()


def main():
    if not DATABASE_PATH.exists():
        print(f"[ERROR] База данных не найдена: {DATABASE_PATH}")
        return

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        cursor = connection.execute(
            """
            DELETE FROM events
            WHERE process_name = ?
            """,
            ("TEST_EXPORT_DEMO.exe",),
        )

        deleted_count = cursor.rowcount
        connection.commit()

        remaining = connection.execute(
            "SELECT COUNT(*) FROM events"
        ).fetchone()[0]

        print(
            f"[OK] Удалено тестовых записей: {deleted_count}"
        )
        print(
            f"[OK] Осталось записей в журнале: {remaining}"
        )

    finally:
        connection.close()

    print("\nОчистка тестового события завершена!")


if __name__ == "__main__":
    main()
