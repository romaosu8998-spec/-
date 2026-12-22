import re
from datetime import date, timedelta

from flask_wtf import FlaskForm
from wtforms import (
    StringField,
    PasswordField,
    DateField,
    SelectField,
    BooleanField,
    SubmitField
)
from wtforms.validators import (
    DataRequired,
    Email,
    Length,
    EqualTo,
    Regexp,
    Optional,
    ValidationError
)
from sqlalchemy import func

from models import User


def bcrypt_length_limit(form, field):
    """
    Bcrypt учитывает только первые 72 байта пароля.
    Длина считается в байтах, так как кириллица занимает 2 байта на символ.
    """
    if field.data and len(field.data.encode("utf-8")) > 72:
        raise ValidationError(
            "Пароль слишком длинный: максимум 72 байта "
            "(около 72 латинских или 36 русских символов)."
        )


NAME_RE = re.compile(r"[A-Za-zА-Яа-яЁё]+(?:[ '’\-][A-Za-zА-Яа-яЁё]+)*")


def person_name(form, field):
    """ФИО: только буквы, пробелы, дефис и апостроф; минимум фамилия и имя."""
    value = " ".join((field.data or "").split())

    if not NAME_RE.fullmatch(value):
        raise ValidationError(
            "ФИО может содержать только буквы, пробелы и дефис, без цифр и спецсимволов."
        )

    if len(value.split(" ")) < 2:
        raise ValidationError("Укажите минимум фамилию и имя.")

    field.data = value


def phone_format(form, field):
    """Принимает +7 900 123-45-67, 8 (900) 123-45-67 и т.п.; сохраняет в едином формате."""
    digits = re.sub(r"\D", "", field.data or "")

    if len(digits) == 11 and digits[0] in "78":
        digits = digits[1:]

    if len(digits) != 10:
        raise ValidationError("Введите номер в формате +7 900 123-45-67.")

    field.data = f"+7 {digits[:3]} {digits[3:6]}-{digits[6:8]}-{digits[8:]}"


def passport_format(form, field):
    """Паспорт РФ: 4 цифры серии и 6 цифр номера."""
    digits = re.sub(r"\D", "", field.data or "")

    if len(digits) != 10:
        raise ValidationError("Серия и номер паспорта: 10 цифр, например 1234 567890.")

    field.data = f"{digits[:4]} {digits[4:]}"


class RegistrationForm(FlaskForm):
    full_name = StringField(
        "ФИО",
        validators=[
            DataRequired(message="Введите ФИО."),
            Length(min=3, max=150, message="ФИО должно содержать от 3 до 150 символов."),
            person_name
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

    phone = StringField(
        "Телефон",
        validators=[
            DataRequired(message="Введите номер телефона."),
            Length(max=30),
            phone_format
        ]
    )

    passport_number = StringField(
        "Серия и номер паспорта",
        validators=[
            DataRequired(message="Введите серию и номер паспорта."),
            Length(max=20),
            passport_format
        ]
    )

    password = PasswordField(
        "Пароль",
        validators=[
            DataRequired(message="Введите пароль."),
            Length(min=8, max=72, message="Пароль должен содержать от 8 до 72 символов."),
            bcrypt_length_limit
        ]
    )

    confirm_password = PasswordField(
        "Повторите пароль",
        validators=[
            DataRequired(message="Повторите пароль."),
            EqualTo("password", message="Пароли не совпадают.")
        ]
    )

    submit = SubmitField("Зарегистрироваться")

    def validate_full_name(self, field):
        field.data = field.data.strip()

        if not field.data:
            raise ValidationError("ФИО не может состоять из пробелов.")


class LoginForm(FlaskForm):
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
            Length(max=128)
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

    submit = SubmitField("Оформить заявку")

    def validate_start_date(self, field):
        if field.data and field.data < date.today():
            raise ValidationError(
                "Нельзя выбрать дату начала аренды в прошлом."
            )

        if field.data and field.data > date.today() + timedelta(days=365):
            raise ValidationError(
                "Аренду можно оформить не более чем на год вперёд."
            )

    def validate_end_date(self, field):
        if field.data and self.start_date.data:
            if field.data <= self.start_date.data:
                raise ValidationError(
                    "Дата окончания должна быть позже даты начала."
                )

            if (field.data - self.start_date.data).days > 365:
                raise ValidationError(
                    "Максимальный срок аренды — 365 суток."
                )


class AccessCodeForm(FlaskForm):
    """Форма проверки 8-значного кода доступа (шаблон check_access_code.html)."""

    access_code = StringField(
        "Код доступа",
        validators=[
            DataRequired(message="Введите код доступа."),
            Regexp(r"^\d{8}$", message="Код состоит ровно из 8 цифр.")
        ]
    )

    submit = SubmitField("Проверить")


class ProfileForm(FlaskForm):
    """Редактирование контактных данных (хранятся в зашифрованном виде)."""

    phone = StringField(
        "Телефон",
        validators=[
            DataRequired(message="Введите номер телефона."),
            Length(max=30),
            phone_format
        ]
    )

    passport_number = StringField(
        "Серия и номер паспорта",
        validators=[
            DataRequired(message="Введите серию и номер паспорта."),
            Length(max=20),
            passport_format
        ]
    )

    submit = SubmitField("Сохранить")


# ----------------------------------------------------------------------
# Панель администратора
# ----------------------------------------------------------------------

ROLE_NAMES = {
    "client": "Клиент",
    "employee": "Сотрудник склада",
    "admin": "Администратор",
}
ROLE_CHOICES = list(ROLE_NAMES.items())


def _email_taken(email, exclude_id=None):
    query = User.query.filter(func.lower(User.email) == email.strip().lower())

    if exclude_id is not None:
        query = query.filter(User.id != exclude_id)

    return query.first() is not None


class AdminUserCreateForm(FlaskForm):
    full_name = StringField(
        "ФИО",
        validators=[
            DataRequired(message="Введите ФИО."),
            Length(min=3, max=150, message="ФИО должно содержать от 3 до 150 символов."),
            person_name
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

    phone = StringField(
        "Телефон",
        validators=[DataRequired(message="Введите номер телефона."), Length(max=30), phone_format]
    )

    passport_number = StringField(
        "Серия и номер паспорта",
        validators=[DataRequired(message="Введите серию и номер паспорта."), Length(max=20), passport_format]
    )

    role = SelectField(
        "Роль",
        choices=ROLE_CHOICES,
        validators=[DataRequired(message="Выберите роль.")]
    )

    password = PasswordField(
        "Пароль",
        validators=[
            DataRequired(message="Введите пароль."),
            Length(min=8, max=72, message="Пароль должен содержать от 8 до 72 символов."),
            bcrypt_length_limit
        ]
    )

    confirm_password = PasswordField(
        "Повторите пароль",
        validators=[
            DataRequired(message="Повторите пароль."),
            EqualTo("password", message="Пароли не совпадают.")
        ]
    )

    submit = SubmitField("Создать пользователя")

    def validate_email(self, field):
        if _email_taken(field.data):
            raise ValidationError("Пользователь с такой почтой уже существует.")


class AdminUserEditForm(FlaskForm):
    full_name = StringField(
        "ФИО",
        validators=[
            DataRequired(message="Введите ФИО."),
            Length(min=3, max=150, message="ФИО должно содержать от 3 до 150 символов."),
            person_name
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

    # Пустое значение = «не менять»
    phone = StringField(
        "Телефон",
        validators=[Optional(), Length(max=30), phone_format]
    )

    passport_number = StringField(
        "Серия и номер паспорта",
        validators=[Optional(), Length(max=20), passport_format]
    )

    role = SelectField(
        "Роль",
        choices=ROLE_CHOICES,
        validators=[DataRequired(message="Выберите роль.")]
    )

    active = BooleanField("Учётная запись активна")

    submit = SubmitField("Сохранить изменения")

    def __init__(self, *args, user_id=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.user_id = user_id

    def validate_email(self, field):
        if _email_taken(field.data, exclude_id=self.user_id):
            raise ValidationError("Эта почта уже используется другим пользователем.")


class AdminPasswordForm(FlaskForm):
    new_password = PasswordField(
        "Новый пароль",
        validators=[
            DataRequired(message="Введите новый пароль."),
            Length(min=8, max=72, message="Пароль должен содержать от 8 до 72 символов."),
            bcrypt_length_limit
        ]
    )

    confirm_password = PasswordField(
        "Повторите пароль",
        validators=[
            DataRequired(message="Повторите пароль."),
            EqualTo("new_password", message="Пароли не совпадают.")
        ]
    )

    submit = SubmitField("Сменить пароль")