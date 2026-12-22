import hashlib
import hmac
import os
import secrets
from datetime import datetime, time, date
from zoneinfo import ZoneInfo

from flask import Flask, redirect, url_for, render_template, request, flash
from flask_login import login_required, current_user
from flask_wtf.csrf import CSRFProtect
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError

from audit import add_audit_log
from auth import auth
from config import Config
from decorators import role_required
from extensions import db, login_manager, bcrypt
from forms import RentalForm, AccessCodeForm, ProfileForm
from models import User, Warehouse, Cell, Rental, AuditLog, AccessCode

PBKDF2_ITERATIONS = 200_000


def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)

    db.init_app(app)
    bcrypt.init_app(app)
    login_manager.init_app(app)
    CSRFProtect(app)

    @login_manager.user_loader
    def load_user(user_id):
        return db.session.get(User, int(user_id))

    def error_page(message, status):
        """Единая страница ошибки вместо голого текста."""
        return render_template("error.html", status=status, message=message), status

    # ------------------------------------------------------------------
    # Коды доступа
    # ------------------------------------------------------------------

    def generate_access_code():
        return f"{secrets.randbelow(100_000_000):08d}"

    def hash_access_code(code):
        salt = secrets.token_bytes(16)

        derived_key = hashlib.pbkdf2_hmac(
            "sha256",
            code.encode("utf-8"),
            salt,
            PBKDF2_ITERATIONS
        )

        return salt.hex() + ":" + derived_key.hex()

    def verify_access_code(code, stored_hash):
        salt_hex, hash_hex = stored_hash.split(":")

        derived_key = hashlib.pbkdf2_hmac(
            "sha256",
            code.encode("utf-8"),
            bytes.fromhex(salt_hex),
            PBKDF2_ITERATIONS
        )

        return hmac.compare_digest(derived_key.hex(), hash_hex)

    def forbid_foreign_rental(rental):
        """Попытка работать с чужой заявкой (подмена ID в URL) — фиксируем в аудите."""
        add_audit_log(
            "access_denied",
            f"Попытка доступа к чужой заявке №{rental.id}: {request.method} {request.path}"
        )
        db.session.commit()
        return error_page("Доступ запрещён", 403)

    # ------------------------------------------------------------------
    # Журналирование отказов в доступе (401 / 403)
    # ------------------------------------------------------------------

    @app.errorhandler(401)
    @app.errorhandler(403)
    def access_denied(error):
        try:
            add_audit_log(
                "access_denied",
                f"Отказ {error.code}: {request.method} {request.path}"
            )
            db.session.commit()
        except Exception:
            db.session.rollback()

        return error_page("У вашей роли нет доступа к этому разделу.", error.code)

    @app.errorhandler(404)
    def not_found(error):
        return error_page("Такой страницы нет. Проверьте адрес или вернитесь в каталог.", 404)

    app.register_blueprint(auth)

    # ------------------------------------------------------------------
    # Общие страницы
    # ------------------------------------------------------------------

    @app.route("/")
    def index():
        if current_user.is_authenticated:
            return redirect(url_for("dashboard"))

        return redirect(url_for("auth.login"))

    @app.route("/dashboard")
    @login_required
    def dashboard():
        return render_template("dashboard.html")

    @app.route("/profile", methods=["GET", "POST"])
    @login_required
    def profile():
        form = ProfileForm()

        if form.validate_on_submit():
            current_user.phone = form.phone.data
            current_user.passport_number = form.passport_number.data

            # В журнал пишем только факт изменения, но не сами персональные данные
            add_audit_log("profile_updated", "Обновлены контактные данные")
            db.session.commit()

            flash("Контактные данные сохранены.", "success")
            return redirect(url_for("profile"))

        return render_template("profile.html", form=form)

    @app.route("/catalog")
    def catalog():
        size = request.args.get("size", "").strip()
        max_price = request.args.get("max_price", "").strip()

        query = (
            Cell.query
            .join(Warehouse)
            .filter(
                Cell.is_available.is_(True),
                Warehouse.is_active.is_(True)
            )
        )

        # Фильтрация по размеру
        if size in ["S", "M", "L"]:
            query = query.filter(Cell.size == size)

        # Фильтрация по максимальной цене
        if max_price:
            try:
                price = float(max_price)

                if price >= 0:
                    query = query.filter(Cell.daily_price <= price)

            except ValueError:
                max_price = ""

        cells = query.order_by(
            Warehouse.name,
            Cell.daily_price
        ).all()

        return render_template(
            "catalog.html",
            cells=cells,
            selected_size=size,
            max_price=max_price
        )

    # ------------------------------------------------------------------
    # Клиент: заявки
    # ------------------------------------------------------------------

    @app.route("/rent/<int:cell_id>", methods=["GET", "POST"])
    @login_required
    @role_required("client", "admin")
    def rent_cell(cell_id):
        cell = db.session.get(Cell, cell_id)

        if cell is None or not cell.is_available:
            return error_page("Ячейка недоступна", 404)

        form = RentalForm()

        if form.validate_on_submit():
            days = (form.end_date.data - form.start_date.data).days
            total_amount = cell.daily_price * days

            rental = Rental(
                user_id=current_user.id,
                cell_id=cell.id,
                start_date=form.start_date.data,
                end_date=form.end_date.data,
                total_amount=total_amount,
                status="pending"
            )

            db.session.add(rental)
            db.session.flush()  # получаем rental.id для записи в журнал

            add_audit_log(
                "rental_created",
                f"Создана заявка №{rental.id} на ячейку {cell.number}"
            )

            db.session.commit()

            return redirect(url_for("dashboard"))

        return render_template(
            "rent.html",
            cell=cell,
            form=form
        )

    @app.route("/my-rentals")
    @login_required
    @role_required("client", "admin")
    def my_rentals():
        rentals = (
            Rental.query
            .filter_by(user_id=current_user.id)
            .order_by(Rental.created_at.desc())
            .all()
        )

        return render_template(
            "my_rentals.html",
            rentals=rentals
        )

    # ------------------------------------------------------------------
    # Сотрудник: обработка заявок
    # ------------------------------------------------------------------

    @app.route("/employee/rentals")
    @login_required
    @role_required("employee", "admin")
    def employee_rentals():
        # По умолчанию показываем только заявки, ожидающие рассмотрения
        status = request.args.get("status", "pending")

        query = Rental.query

        if status in ("pending", "approved", "rejected"):
            query = query.filter(Rental.status == status)
        else:
            status = "all"

        # Счётчики считаем в БД, а не по выводимому списку
        counts = dict(
            db.session.query(Rental.status, func.count(Rental.id))
            .group_by(Rental.status)
            .all()
        )

        rentals = (
            query
            .order_by(Rental.created_at.desc())
            .limit(100)
            .all()
        )

        return render_template(
            "employee_rentals.html",
            rentals=rentals,
            status=status,
            total_count=sum(counts.values()),
            pending_count=counts.get("pending", 0),
            approved_count=counts.get("approved", 0),
            rejected_count=counts.get("rejected", 0),
        )

    @app.route("/employee/rental/<int:rental_id>/approve", methods=["POST"])
    @login_required
    @role_required("employee", "admin")
    def approve_rental(rental_id):
        rental = db.session.get(Rental, rental_id)

        if rental is None:
            return error_page("Заявка не найдена", 404)

        if rental.status != "pending":
            return error_page("Эта заявка уже обработана", 400)

        # Проверяем пересечение с другими подтверждёнными арендами
        conflict = Rental.query.filter(
            Rental.cell_id == rental.cell_id,
            Rental.id != rental.id,
            Rental.status == "approved",
            Rental.start_date < rental.end_date,
            Rental.end_date > rental.start_date
        ).first()

        if conflict:
            flash(
                f"Заявку №{rental.id} подтвердить нельзя: на этот период ячейка "
                f"уже арендована по заявке №{conflict.id} "
                f"({conflict.start_date} — {conflict.end_date}).",
                "danger"
            )
            return redirect(url_for("employee_rentals"))

        rental.status = "approved"

        add_audit_log(
            "rental_approved",
            f"Сотрудник {current_user.email} подтвердил заявку №{rental.id}"
        )

        db.session.commit()

        return redirect(url_for("employee_rentals"))

    @app.route("/employee/rental/<int:rental_id>/reject", methods=["POST"])
    @login_required
    @role_required("employee", "admin")
    def reject_rental(rental_id):
        rental = db.session.get(Rental, rental_id)

        if rental is None:
            return error_page("Заявка не найдена", 404)

        if rental.status != "pending":
            return error_page("Эта заявка уже обработана", 400)

        rental.status = "rejected"

        add_audit_log(
            "rental_rejected",
            f"Сотрудник {current_user.email} отклонил заявку №{rental.id}"
        )

        db.session.commit()

        return redirect(url_for("employee_rentals"))

    # ------------------------------------------------------------------
    # Служебные страницы для проверки разграничения ролей
    # ------------------------------------------------------------------

    @app.route("/client-area")
    @login_required
    @role_required("client", "admin")
    def client_area():
        return render_template("role_page.html", title="Кабинет клиента", text="Доступ разрешён клиентам.")

    @app.route("/employee-panel")
    @login_required
    @role_required("employee", "admin")
    def employee_panel():
        return render_template("role_page.html", title="Панель сотрудника", text="Доступ разрешён сотрудникам.")

    @app.route("/admin-panel")
    @login_required
    @role_required("admin")
    def admin_panel():
        return render_template("role_page.html", title="Панель администратора", text="Полный доступ к системе.")

    @app.route("/admin/audit")
    @login_required
    @role_required("admin")
    def audit_logs():
        logs = (
            AuditLog.query
            .order_by(AuditLog.created_at.desc())
            .limit(500)
            .all()
        )

        moscow_tz = ZoneInfo("Europe/Moscow")

        for log in logs:
            if log.created_at:
                log.created_at = log.created_at.replace(
                    tzinfo=ZoneInfo("UTC")
                ).astimezone(moscow_tz)

        return render_template(
            "audit_logs.html",
            logs=logs
        )

    # ------------------------------------------------------------------
    # Клиент: код доступа
    # ------------------------------------------------------------------

    @app.route(
        "/my-rentals/<int:rental_id>/generate-code",
        methods=["POST"]
    )
    @login_required
    @role_required("client", "admin")
    def generate_rental_code(rental_id):
        rental = db.session.get(Rental, rental_id)

        if rental is None:
            return error_page("Заявка не найдена", 404)

        if rental.user_id != current_user.id:
            return forbid_foreign_rental(rental)

        if rental.status != "approved":
            return error_page("Аренда ещё не подтверждена", 400)

        existing_code = AccessCode.query.filter_by(
            rental_id=rental.id
        ).first()

        if existing_code:
            return error_page("Код доступа уже был создан", 400)

        code = generate_access_code()

        expires_at = datetime.combine(
            rental.end_date,
            time.max
        )

        access_code = AccessCode(
            rental_id=rental.id,
            code_hash=hash_access_code(code),
            expires_at=expires_at,
            failed_attempts=0,
            is_blocked=False
        )

        db.session.add(access_code)

        add_audit_log(
            "access_code_created",
            f"Создан код доступа для заявки №{rental.id}"
        )

        try:
            db.session.commit()
        except IntegrityError:
            # Двойной клик / параллельный запрос: unique(rental_id) не даст создать второй код
            db.session.rollback()
            return error_page("Код доступа уже был создан", 400)

        return render_template(
            "access_code_created.html",
            access_code=code,  # имя переменной должно совпадать с шаблоном
            rental=rental
        )

    @app.route(
        "/my-rentals/<int:rental_id>/check-code",
        methods=["GET", "POST"]
    )
    @login_required
    @role_required("client", "admin")
    def check_rental_code(rental_id):
        rental = db.session.get(Rental, rental_id)

        if rental is None:
            return error_page("Заявка не найдена", 404)

        if rental.user_id != current_user.id:
            return forbid_foreign_rental(rental)

        access_code = AccessCode.query.filter_by(
            rental_id=rental.id
        ).first()

        if access_code is None:
            return error_page("Код доступа не создан", 404)

        if access_code.is_blocked:
            return error_page("Код доступа заблокирован", 403)

        today = date.today()

        if today < rental.start_date:
            add_audit_log(
                "access_before_rental",
                f"Попытка доступа до начала аренды №{rental.id}"
            )
            db.session.commit()
            return error_page("Срок аренды ещё не начался", 403)

        if today > rental.end_date:
            add_audit_log(
                "access_after_rental",
                f"Попытка доступа после окончания аренды №{rental.id}"
            )
            db.session.commit()
            return error_page("Срок аренды завершён", 403)

        if datetime.now() > access_code.expires_at:
            return error_page("Срок действия кода истёк", 403)

        form = AccessCodeForm()

        if form.validate_on_submit():
            entered_code = form.access_code.data.strip()

            if verify_access_code(entered_code, access_code.code_hash):
                add_audit_log(
                    "access_code_verified",
                    f"Успешная проверка кода для аренды №{rental.id}"
                )
                db.session.commit()

                return render_template(
                    "access_granted.html",
                    rental=rental
                )

            access_code.failed_attempts += 1

            add_audit_log(
                "access_code_failed",
                f"Неверный код доступа для аренды №{rental.id}"
            )

            if access_code.failed_attempts >= 5:
                access_code.is_blocked = True

                add_audit_log(
                    "access_code_blocked",
                    f"Код доступа аренды №{rental.id} заблокирован после 5 ошибок"
                )

            db.session.commit()

            if access_code.is_blocked:
                return error_page("Код заблокирован после 5 неправильных попыток", 403)

            return render_template(
                "check_access_code.html",
                rental=rental,
                form=form,
                error="Неверный код. Попробуйте ещё раз."
            )

        return render_template(
            "check_access_code.html",
            rental=rental,
            form=form,
            error=None
        )

    return app


app = create_app()


if __name__ == "__main__":
    with app.app_context():
        db.create_all()
        print("База данных подключена!")

    # debug включается только явно: FLASK_DEBUG=1 в .env (никогда не на сервере)
    app.run(debug=os.getenv("FLASK_DEBUG", "0") == "1")