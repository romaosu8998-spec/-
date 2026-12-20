from flask import request
from flask_login import current_user

from extensions import db
from models import AuditLog


def add_audit_log(action, details, user_id=None):
    """
    Добавляет запись в журнал аудита (commit выполняет вызывающий код).

    user_id передаётся явно, когда пользователь ещё не вошёл в систему
    (например, при неудачной попытке входа в существующий аккаунт).
    """
    if user_id is None and current_user.is_authenticated:
        user_id = current_user.id

    db.session.add(
        AuditLog(
            user_id=user_id,
            action=action,
            details=details,
            ip_address=request.remote_addr,
        )
    )