import hashlib
from datetime import datetime
from werkzeug.security import check_password_hash
from extensions import db, bcrypt
from flask_login import UserMixin
from crypto_utils import encrypt_data, decrypt_data
from sqlalchemy.types import TypeDecorator, String

def mask_digits(value, keep=2):
    """Заменяет все цифры, кроме последних keep, на «*» (форматирование сохраняется)."""
    total = sum(ch.isdigit() for ch in value)
    seen = 0
    result = []

    for ch in value:
        if ch.isdigit():
            seen += 1
            result.append(ch if seen > total - keep else "*")
        else:
            result.append(ch)

    return "".join(result)


class EncryptedString(TypeDecorator):
    impl = String
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is None:
            return None

        return encrypt_data(value)

    def process_result_value(self, value, dialect):
        if value is None:
            return None

        return decrypt_data(value)

class User(UserMixin, db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)

    full_name = db.Column(EncryptedString(500), nullable=False)

    email = db.Column(
        db.String(150),
        unique=True,
        nullable=False,
        index=True
    )

    # Персональные данные: в БД хранятся только в зашифрованном виде (Fernet).
    # nullable=True, потому что у ранее созданных пользователей этих данных нет.
    phone = db.Column(EncryptedString(500), nullable=True)
    passport_number = db.Column(EncryptedString(500), nullable=True)

    password_hash = db.Column(db.String(255), nullable=False)

    role = db.Column(
        db.String(30),
        nullable=False,
        default="client"
    )

    is_active = db.Column(
        db.Boolean,
        nullable=False,
        default=True
    )

    created_at = db.Column(
        db.DateTime,
        default=datetime.utcnow,
        nullable=False
    )

    @property
    def session_digest(self):
        """Отпечаток пароля: при смене пароля все старые сессии пользователя становятся недействительными."""
        return hashlib.sha256(self.password_hash.encode("utf-8")).hexdigest()[:16]

    def get_id(self):
        return f"{self.id}:{self.session_digest}"

    @property
    def masked_phone(self):
        if not self.phone:
            return None

        if self.phone.startswith("+7 "):
            return "+7 " + mask_digits(self.phone[3:], keep=2)

        return mask_digits(self.phone, keep=2)

    @property
    def masked_passport(self):
        if not self.passport_number:
            return None

        return mask_digits(self.passport_number, keep=3)

    def set_password(self, password):
        # Bcrypt: хеш со встроенной солью и параметром сложности (cost factor)
        self.password_hash = bcrypt.generate_password_hash(password).decode("utf-8")

    def check_password(self, password):
        # Новый формат: bcrypt ($2b$...)
        if self.password_hash.startswith("$2"):
            try:
                return bcrypt.check_password_hash(self.password_hash, password)
            except ValueError:
                # пароль длиннее 72 байт
                return False

        # Старый формат (Werkzeug): оставлен, чтобы существующие пользователи
        # могли войти; при входе хеш автоматически заменяется на bcrypt.
        return check_password_hash(self.password_hash, password)

    def upgrade_hash_if_needed(self, password):
        """Заменяет старый хеш Werkzeug на bcrypt. Вызывать только после успешной проверки пароля."""
        if self.password_hash.startswith("$2"):
            return False

        if len(password.encode("utf-8")) > 72:
            return False  # bcrypt не умеет хешировать такие пароли

        self.set_password(password)
        return True

class Warehouse(db.Model):
    __tablename__ = "warehouses"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(150), nullable=False)
    address = db.Column(db.String(255), nullable=False)
    description = db.Column(db.Text)
    is_active = db.Column(db.Boolean, nullable=False, default=True)

    cells = db.relationship("Cell", backref="warehouse", lazy=True)


class Cell(db.Model):
    __tablename__ = "cells"

    id = db.Column(db.Integer, primary_key=True)
    warehouse_id = db.Column(
        db.Integer, db.ForeignKey("warehouses.id"), nullable=False
    )
    number = db.Column(db.String(30), nullable=False)
    size = db.Column(db.String(30), nullable=False)
    area_sqm = db.Column(db.Numeric(8, 2), nullable=False)
    daily_price = db.Column(db.Numeric(10, 2), nullable=False)
    is_available = db.Column(db.Boolean, nullable=False, default=True)


class Rental(db.Model):
    __tablename__ = "rentals"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    cell_id = db.Column(db.Integer, db.ForeignKey("cells.id"), nullable=False)
    start_date = db.Column(db.Date, nullable=False)
    end_date = db.Column(db.Date, nullable=False)
    total_amount = db.Column(db.Numeric(12, 2), nullable=False)
    status = db.Column(db.String(30), nullable=False, default="pending")
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    cell = db.relationship("Cell", backref="rentals")
    user = db.relationship("User", backref="rentals")


class Payment(db.Model):
    __tablename__ = "payments"

    id = db.Column(db.Integer, primary_key=True)
    rental_id = db.Column(db.Integer, db.ForeignKey("rentals.id"), nullable=False, unique=True)
    amount = db.Column(db.Numeric(12, 2), nullable=False)
    status = db.Column(db.String(30), nullable=False, default="pending")
    payment_method = db.Column(db.String(50))
    transaction_reference = db.Column(db.String(100), unique=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)


class AccessCode(db.Model):
    __tablename__ = "access_codes"

    id = db.Column(db.Integer, primary_key=True)
    rental_id = db.Column(db.Integer, db.ForeignKey("rentals.id"), nullable=False, unique=True)
    code_hash = db.Column(db.String(255), nullable=False)
    expires_at = db.Column(db.DateTime, nullable=False)
    failed_attempts = db.Column(db.Integer, nullable=False, default=0)
    is_blocked = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)


class AuditLog(db.Model):
    __tablename__ = "audit_logs"

    id = db.Column(db.Integer, primary_key=True)

    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id"),
        nullable=True
    )

    action = db.Column(
        db.String(100),
        nullable=False
    )

    details = db.Column(db.Text)

    ip_address = db.Column(db.String(45))

    created_at = db.Column(
        db.DateTime,
        default=datetime.utcnow,
        nullable=False
    )

    user = db.relationship(
        "User",
        backref="audit_logs"
    )