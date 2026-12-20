
from datetime import date

from flask_wtf import FlaskForm
from wtforms import (
    StringField,
    PasswordField,
    DateField,
    SubmitField
)
from wtforms.validators import (
    DataRequired,
    Email,
    Length,
    EqualTo,
    ValidationError
)


class RegistrationForm(FlaskForm):
    full_name = StringField(
        "ФИО",
        validators=[
            DataRequired(message="Введите ФИО."),
            Length(min=3, max=150, message="ФИО должно содержать от 3 до 150 символов.")
        ]
    )

    email = StringField(
        "Электронная почта",
        validators=[
            DataRequired(message="Введите email."),
            Email(message="Введите корректный email."),
            Length(max=150)
        ]
    )

    password = PasswordField(
        "Пароль",
        validators=[
            DataRequired(message="Введите пароль."),
            Length(min=8, max=128, message="Пароль должен содержать от 8 до 128 символов.")
        ]
    )

    confirm_password = PasswordField(
        "Повторите пароль",
        validators=[
            DataRequired(message="Повторите пароль."),
            EqualTo("password", message="Пароли не совпадают.")
        ]
    )

    def validate_full_name(self, field):
        field.data = field.data.strip()

        if not field.data:
            raise ValidationError("ФИО не может состоять из пробелов.")

    submit = SubmitField("Зарегистрироваться")


class LoginForm(FlaskForm):
    email = StringField(
        "Электронная почта",
        validators=[
            DataRequired(message="Введите email."),
            Email(message="Введите корректный email.")
        ]
    )

    password = PasswordField(
        "Пароль",
        validators=[
            DataRequired(message="Введите пароль.")
        ]
    )

    submit = SubmitField("Войти")


class RentalForm(FlaskForm):
    start_date = DateField(
        "Дата начала аренды",
        validators=[
            DataRequired(message="Укажите дату начала аренды.")
        ]
    )

    end_date = DateField(
        "Дата окончания аренды",
        validators=[
            DataRequired(message="Укажите дату окончания аренды.")
        ]
    )

    def validate_start_date(self, field):
        if field.data and field.data < date.today():
            raise ValidationError(
                "Нельзя выбрать дату начала аренды в прошлом."
            )

    def validate_end_date(self, field):
        if field.data and self.start_date.data:
            if field.data <= self.start_date.data:
                raise ValidationError(
                    "Дата окончания должна быть позже даты начала."
                )

    submit = SubmitField("Оформить заявку")
