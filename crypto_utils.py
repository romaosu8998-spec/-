
import os

from cryptography.fernet import Fernet, InvalidToken
from dotenv import load_dotenv


load_dotenv()

key = os.getenv("ENCRYPTION_KEY")

if not key:
    raise RuntimeError(
        "ENCRYPTION_KEY не найден в файле .env. "
        "Проверь наличие ключа шифрования."
    )

try:
    fernet = Fernet(key.encode("utf-8"))
except (ValueError, TypeError):
    raise RuntimeError(
        "ENCRYPTION_KEY имеет неправильный формат. "
        "Создай корректный ключ Fernet."
    )


def encrypt_data(data):
    if data is None:
        return None

    if not isinstance(data, str):
        raise TypeError("Для шифрования передаётся строка.")

    if data == "":
        return ""

    return fernet.encrypt(
        data.encode("utf-8")
    ).decode("utf-8")


def decrypt_data(data):
    if data is None:
        return None

    if not isinstance(data, str):
        raise TypeError("Для расшифровки передаётся строка.")

    if data == "":
        return ""

    try:
        return fernet.decrypt(
            data.encode("utf-8")
        ).decode("utf-8")

    except InvalidToken:
        raise RuntimeError(
            "Не удалось расшифровать данные. "
            "Проверь ключ шифрования и целостность данных."
        )
