
from app import app
from extensions import db
from crypto_utils import encrypt_data
from sqlalchemy import text


def migrate_old_users():
    with app.app_context():
        users = db.session.execute(
            text("SELECT id, full_name FROM users")
        ).fetchall()

        encrypted_count = 0

        for user in users:
            full_name = user.full_name

            # Fernet-зашифрованные строки начинаются с gAAAA
            if full_name.startswith("gAAAA"):
                continue

            encrypted_name = encrypt_data(full_name)

            db.session.execute(
                text("""
                    UPDATE users
                    SET full_name = :full_name
                    WHERE id = :user_id
                """),
                {
                    "full_name": encrypted_name,
                    "user_id": user.id
                }
            )

            encrypted_count += 1

        db.session.commit()

        print(f"Миграция завершена. Зашифровано записей: {encrypted_count}")


if __name__ == "__main__":
    migrate_old_users()
