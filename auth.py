from flask import Blueprint, render_template, redirect, url_for, flash, session
from flask_login import login_user, logout_user, login_required, current_user
from sqlalchemy.exc import IntegrityError

from audit import add_audit_log
from extensions import db
from forms import RegistrationForm, LoginForm
from models import User

auth = Blueprint("auth", __name__)


@auth.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    form = RegistrationForm()

    if form.validate_on_submit():
        email = form.email.data.strip().lower()

        user = User(
            full_name=form.full_name.data.strip(),
            email=email,
            phone=form.phone.data,
            passport_number=form.passport_number.data,
            role="client"
        )
        user.set_password(form.password.data)

        db.session.add(user)

        try:
            # flush отправляет INSERT и выдаёт id; дубликат email вызовет IntegrityError здесь
            db.session.flush()

            add_audit_log(
                "user_registered",
                f"Зарегистрирован новый пользователь {email}",
                user_id=user.id
            )

            db.session.commit()
            flash("Регистрация прошла успешно. Теперь войдите.", "success")
            return redirect(url_for("auth.login"))

        except IntegrityError:
            db.session.rollback()

            add_audit_log(
                "register_failed",
                f"Попытка повторной регистрации на email {email}"
            )
            db.session.commit()

            flash("Пользователь с такой почтой уже существует.", "danger")

    return render_template("register.html", form=form)


@auth.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    form = LoginForm()

    if form.validate_on_submit():
        email = form.email.data.strip().lower()
        user = User.query.filter_by(email=email).first()

        if user and user.is_active and user.check_password(form.password.data):
            # Обновление старого хеша выполняем ДО login_user: идентификатор сессии
            # зависит от хеша пароля.
            upgraded = user.upgrade_hash_if_needed(form.password.data)

            session.permanent = True
            login_user(user)

            add_audit_log("login_success", f"Успешный вход: {email}", user_id=user.id)

            if upgraded:
                add_audit_log(
                    "password_hash_upgraded",
                    f"Хеш пароля {email} обновлён до bcrypt",
                    user_id=user.id
                )
            db.session.commit()

            flash("Вы успешно вошли в систему.", "success")
            return redirect(url_for("dashboard"))

        # Пользователю всегда показываем одно и то же сообщение,
        # а причину фиксируем только в журнале аудита.
        if user is None:
            reason = "аккаунт не найден"
        elif not user.is_active:
            reason = "аккаунт отключён"
        else:
            reason = "неверный пароль"

        add_audit_log(
            "login_failed",
            f"Неудачный вход: {email} ({reason})",
            user_id=user.id if user else None
        )
        db.session.commit()

        flash("Неверная почта или пароль.", "danger")

    return render_template("login.html", form=form)


@auth.route("/logout", methods=["POST"])
@login_required
def logout():
    add_audit_log("logout", f"Выход из системы: {current_user.email}")
    db.session.commit()

    logout_user()
    flash("Вы вышли из системы.", "info")
    return redirect(url_for("auth.login"))