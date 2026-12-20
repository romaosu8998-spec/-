
from flask import Blueprint, render_template, redirect, url_for, flash
from flask_login import login_user, logout_user, login_required, current_user
from sqlalchemy.exc import IntegrityError

from extensions import db
from models import User
from forms import RegistrationForm, LoginForm
from flask import session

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
            role="client"
        )
        user.set_password(form.password.data)

        db.session.add(user)

        try:
            db.session.commit()
            flash("Регистрация прошла успешно. Теперь войдите.", "success")
            return redirect(url_for("auth.login"))
        except IntegrityError:
            db.session.rollback()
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
            session.permanent = True
            login_user(user)
            flash("Вы успешно вошли в систему.", "success")
            return redirect(url_for("dashboard"))

        flash("Неверная почта или пароль.", "danger")

    return render_template("login.html", form=form)


@auth.route("/logout", methods=["POST"])
@login_required
def logout():
    logout_user()
    flash("Вы вышли из системы.", "info")
    return redirect(url_for("auth.login"))
