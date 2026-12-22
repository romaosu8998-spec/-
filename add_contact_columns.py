"""
Добавляет в существующую таблицу users колонки phone и passport_number.

Запускать ОДИН РАЗ перед первым запуском обновлённой версии приложения:

    python add_contact_columns.py

Данные пользователей не затрагиваются; у существующих пользователей
новые поля будут пустыми (их можно заполнить на странице «Профиль»).
Повторный запуск безопасен.
"""

from sqlalchemy import inspect, text

from app import app
from extensions import db

NEW_COLUMNS = {
    "phone": "VARCHAR(500)",
    "passport_number": "VARCHAR(500)",
}


def main():
    with app.app_context():
        existing = {column["name"] for column in inspect(db.engine).get_columns("users")}

        for name, ddl in NEW_COLUMNS.items():
            if name in existing:
                print(f"Колонка {name} уже существует, пропускаю.")
                continue

            db.session.execute(text(f"ALTER TABLE users ADD COLUMN {name} {ddl}"))
            print(f"Добавлена колонка {name}.")

        db.session.commit()
        print("Готово.")


if __name__ == "__main__":
    main()