"""
Создание учётной записи администратора (или назначение роли существующему пользователю).

    python create_admin.py

Скрипт спросит email, ФИО (для нового пользователя) и пароль.
Пароль вводится скрытно и хранится только в виде bcrypt-хеша.
Действие записывается в журнал аудита.
"""

import getpass
import re

from sqlalchemy import func

from app import app
from extensions import db
from models import User, AuditLog

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
NAME_RE = re.compile(r"[A-Za-zА-Яа-яЁё]+(?:[ '’\-][A-Za-zА-Яа-яЁё]+)*")


def create_or_promote(email, full_name, password):
    """Возвращает (пользователь, создан_ли_новый)."""
    email = email.strip().lower()

    if not EMAIL_RE.match(email) or len(email) > 150:
        raise ValueError("Некорректный email.")

    if not 8 <= len(password) <= 72 or len(password.encode("utf-8")) > 72:
        raise ValueError("Пароль должен содержать от 8 до 72 символов (не более 72 байт).")

    user = User.query.filter(func.lower(User.email) == email).first()
    created = user is None

    if created:
        full_name = " ".join((full_name or "").split())

        if not NAME_RE.fullmatch(full_name) or len(full_name.split(" ")) < 2:
            raise ValueError("ФИО: только буквы, минимум фамилия и имя.")

        user = User(full_name=full_name, email=email, role="admin", is_active=True)
        db.session.add(user)

    user.role = "admin"
    user.is_active = True
    user.set_password(password)

    db.session.flush()
    db.session.add(AuditLog(
        user_id=user.id,
        action="admin_user_created" if created else "admin_role_changed",
        details=(
            f"Через консоль создан администратор {email}" if created
            else f"Через консоль пользователю {email} назначена роль «Администратор» и задан новый пароль"
        ),
        ip_address="консоль"
    ))
    db.session.commit()

    return user, created


def main():
    email = input("Email администратора: ").strip()

    with app.app_context():
        exists = User.query.filter(func.lower(User.email) == email.lower()).first() is not None

        full_name = ""
        if exists:
            answer = input("Пользователь уже существует. Назначить администратором и задать новый пароль? (да/нет): ")
            if answer.strip().lower() not in ("да", "д", "y", "yes"):
                print("Отменено.")
                return
        else:
            full_name = input("ФИО (Фамилия Имя Отчество): ")

        password = getpass.getpass("Пароль (8-72 символа): ")

        if password != getpass.getpass("Повторите пароль: "):
            print("Пароли не совпадают.")
            return

        try:
            user, created = create_or_promote(email, full_name, password)
        except ValueError as error:
            print(f"Ошибка: {error}")
            return

        print(("Создан администратор" if created else "Роль назначена") + f": {user.email}")


if __name__ == "__main__":
    main()