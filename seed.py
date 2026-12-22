"""
Заполнение базы тестовыми данными (по ТЗ: не менее 5000 записей в основной таблице).

Запуск (из папки проекта, с активированным venv):

    python seed.py                  # 5000 заявок, 200 клиентов, 6 складов, 180 ячеек
    python seed.py --with-audit     # то же + записи журнала аудита (для дашборда ИБ)
    python seed.py --rentals 8000   # другое количество заявок
    python seed.py --clean          # удалить ТОЛЬКО данные, созданные этим скриптом

Ваши реальные данные скрипт не трогает: тестовые клиенты имеют email вида
clientNNNN@seed.example.com, а тестовые склады помечены в поле description.
Все тестовые пользователи имеют пароль SEED_PASSWORD (см. ниже).
"""

import argparse
import random
from datetime import date, datetime, timedelta
from decimal import Decimal
from uuid import uuid4

from sqlalchemy import delete, func, or_, select

from app import app
from extensions import db, bcrypt
from models import User, Warehouse, Cell, Rental, Payment, AccessCode, AuditLog

SEED_EMAIL_DOMAIN = "seed.example.com"
SEED_MARK = "Тестовые данные (seed.py)"
SEED_PASSWORD = "Seed12345"
RANDOM_SEED = 2026  # одинаковые данные при каждом запуске

# ----------------------------------------------------------------------
# Справочники
# ----------------------------------------------------------------------

MALE_SURNAMES = [
    "Иванов", "Смирнов", "Кузнецов", "Попов", "Васильев", "Петров", "Соколов",
    "Михайлов", "Новиков", "Фёдоров", "Морозов", "Волков", "Алексеев", "Лебедев",
    "Семёнов", "Егоров", "Павлов", "Козлов", "Степанов", "Николаев", "Орлов",
    "Андреев", "Макаров", "Никитин", "Захаров",
]
FEMALE_SURNAMES = [s + "а" for s in MALE_SURNAMES]
MALE_NAMES = [
    "Александр", "Дмитрий", "Максим", "Сергей", "Андрей", "Алексей", "Артём",
    "Илья", "Кирилл", "Михаил", "Никита", "Матвей", "Роман", "Егор", "Арсений",
]
FEMALE_NAMES = [
    "Анна", "Мария", "Елена", "Дарья", "Анастасия", "Виктория", "Полина",
    "Елизавета", "Ксения", "Софья", "Алиса", "Валерия", "Ольга", "Татьяна", "Наталья",
]
MALE_PATRONYMICS = [
    "Александрович", "Дмитриевич", "Сергеевич", "Андреевич", "Алексеевич",
    "Иванович", "Михайлович", "Николаевич", "Владимирович", "Павлович",
]
FEMALE_PATRONYMICS = [p[:-2] + "на" for p in MALE_PATRONYMICS]  # Александрович -> Александровна

WAREHOUSES = [
    ("Склад «Север-1»", "Москва, ул. Складочная, 12"),
    ("Склад «Север-2»", "Москва, Дмитровское шоссе, 100"),
    ("Склад «Юг»", "Москва, Варшавское шоссе, 74"),
    ("Склад «Восток»", "Москва, Щёлковское шоссе, 55"),
    ("Склад «Запад»", "Москва, Минская ул., 21"),
    ("Склад «Центр»", "Москва, Огородный проезд, 5"),
]

# размер: (диапазон площади м², диапазон цены ₽/сутки)
SIZES = {
    "S": ((1, 3), (100, 250)),
    "M": ((4, 8), (300, 600)),
    "L": ((9, 20), (700, 1500)),
}
CELLS_PER_WAREHOUSE = 30

PAYMENT_METHODS = ["card"] * 6 + ["sbp"] * 3 + ["cash"]
PAYMENT_STATUSES = ["paid"] * 22 + ["pending"] * 2 + ["refunded"]

# IP-адреса «злоумышленников» в тестовом журнале (зарезервированы для документации, RFC 5737)
SUSPICIOUS_IPS = ["203.0.113.7", "198.51.100.23", "192.0.2.99"]

HISTORY_START = date(2025, 1, 1)
LAST_APPROVED_START = date(2027, 1, 15)  # дальше подтверждённые аренды не планируем


# ----------------------------------------------------------------------
# Вспомогательные функции
# ----------------------------------------------------------------------

def random_full_name():
    if random.random() < 0.5:
        return " ".join([
            random.choice(MALE_SURNAMES),
            random.choice(MALE_NAMES),
            random.choice(MALE_PATRONYMICS),
        ])

    return " ".join([
        random.choice(FEMALE_SURNAMES),
        random.choice(FEMALE_NAMES),
        random.choice(FEMALE_PATRONYMICS),
    ])


def random_phone():
    return (
        f"+7 9{random.randint(0, 99):02d} {random.randint(0, 999):03d}-"
        f"{random.randint(0, 99):02d}-{random.randint(0, 99):02d}"
    )


def random_passport():
    """Вымышленные паспортные данные для тестов (не реальные люди)."""
    return f"{random.randint(1000, 9999)} {random.randint(100000, 999999)}"


def random_ip():
    return random.choice([
        f"192.168.{random.randint(0, 5)}.{random.randint(2, 254)}",
        f"10.0.{random.randint(0, 20)}.{random.randint(2, 254)}",
        f"172.16.{random.randint(0, 10)}.{random.randint(2, 254)}",
    ])


def random_datetime_between(start, end):
    seconds = int((end - start).total_seconds())
    return start + timedelta(seconds=random.randint(0, max(seconds, 1)))


def created_before(start_date, now):
    """Дата создания заявки: за 1-20 суток до начала аренды, но не в будущем."""
    candidate = datetime.combine(start_date, datetime.min.time()) - timedelta(
        days=random.randint(1, 20), hours=random.randint(0, 23),
        minutes=random.randint(0, 59)
    )
    latest = now - timedelta(hours=random.randint(1, 24 * 30))
    return min(candidate, latest)


# ----------------------------------------------------------------------
# Очистка тестовых данных
# ----------------------------------------------------------------------

def clean_seed():
    seed_user_ids = select(User.id).where(User.email.like(f"%@{SEED_EMAIL_DOMAIN}"))
    seed_cell_ids = (
        select(Cell.id)
        .join(Warehouse, Cell.warehouse_id == Warehouse.id)
        .where(Warehouse.description == SEED_MARK)
    )
    seed_rental_ids = select(Rental.id).where(
        or_(Rental.user_id.in_(seed_user_ids), Rental.cell_id.in_(seed_cell_ids))
    )

    result = {}
    result["audit_logs"] = db.session.execute(
        delete(AuditLog).where(
            or_(
                AuditLog.user_id.in_(seed_user_ids),
                # тестовые попытки подбора пароля (без привязки к пользователю)
                (AuditLog.user_id.is_(None)) & (AuditLog.ip_address.in_(SUSPICIOUS_IPS)),
            )
        )
    ).rowcount
    result["payments"] = db.session.execute(
        delete(Payment).where(Payment.rental_id.in_(seed_rental_ids))
    ).rowcount
    result["access_codes"] = db.session.execute(
        delete(AccessCode).where(AccessCode.rental_id.in_(seed_rental_ids))
    ).rowcount
    result["rentals"] = db.session.execute(
        delete(Rental).where(
            or_(Rental.user_id.in_(seed_user_ids), Rental.cell_id.in_(seed_cell_ids))
        )
    ).rowcount
    result["cells"] = db.session.execute(
        delete(Cell).where(Cell.id.in_(seed_cell_ids))
    ).rowcount
    result["warehouses"] = db.session.execute(
        delete(Warehouse).where(Warehouse.description == SEED_MARK)
    ).rowcount
    result["users"] = db.session.execute(
        delete(User).where(User.email.like(f"%@{SEED_EMAIL_DOMAIN}"))
    ).rowcount

    db.session.commit()
    return result


# ----------------------------------------------------------------------
# Генерация
# ----------------------------------------------------------------------

def seed(rentals_total, clients_total, with_audit):
    random.seed(RANDOM_SEED)
    now = datetime.utcnow()
    today = date.today()

    password_hash = bcrypt.generate_password_hash(SEED_PASSWORD).decode("utf-8")

    # --- пользователи ---------------------------------------------------
    clients = []
    for i in range(1, clients_total + 1):
        clients.append(User(
            full_name=random_full_name(),
            email=f"client{i:04d}@{SEED_EMAIL_DOMAIN}",
            phone=random_phone(),
            passport_number=random_passport(),
            password_hash=password_hash,
            role="client",
            is_active=True,
            created_at=random_datetime_between(
                datetime.combine(HISTORY_START, datetime.min.time()),
                now - timedelta(days=30),
            ),
        ))

    employees = []
    if with_audit:
        for i in range(1, 4):
            employees.append(User(
                full_name=random_full_name(),
                email=f"employee{i:02d}@{SEED_EMAIL_DOMAIN}",
                password_hash=password_hash,
                role="employee",
                is_active=True,
                created_at=datetime.combine(HISTORY_START, datetime.min.time()),
            ))

    db.session.add_all(clients + employees)

    # --- склады и ячейки ------------------------------------------------
    warehouses = []
    for name, address in WAREHOUSES:
        warehouses.append(Warehouse(
            name=name, address=address, description=SEED_MARK, is_active=True
        ))
    db.session.add_all(warehouses)
    db.session.flush()

    cells = []
    for wh_index, warehouse in enumerate(warehouses, start=1):
        for n in range(1, CELLS_PER_WAREHOUSE + 1):
            size = random.choices(["S", "M", "L"], weights=[50, 35, 15])[0]
            (a_lo, a_hi), (p_lo, p_hi) = SIZES[size]
            cells.append(Cell(
                warehouse_id=warehouse.id,
                number=f"{size}-{wh_index}{n:03d}",
                size=size,
                area_sqm=Decimal(str(round(random.uniform(a_lo, a_hi), 2))),
                daily_price=Decimal(random.randrange(p_lo, p_hi + 1, 10)),
                is_available=random.random() > 0.05,
            ))
    db.session.add_all(cells)
    db.session.flush()

    # --- план заявок ----------------------------------------------------
    n_approved = int(rentals_total * 0.55)
    n_pending = int(rentals_total * 0.15)
    n_rejected = rentals_total - n_approved - n_pending

    plans = []  # (status, cell, start, end, created_at)

    # Подтверждённые: на каждой ячейке периоды НЕ пересекаются.
    # Сначала для каждой ячейки строим цепочку непересекающихся периодов на весь
    # интервал истории, затем случайно выбираем нужное количество. Подмножество
    # непересекающихся периодов тоже не пересекается, а нагрузка по месяцам
    # получается равномерной (без «всплесков» в последнем месяце).
    gap_max = 25
    while True:
        candidates = []
        for cell in cells:
            cursor = HISTORY_START + timedelta(days=random.randint(0, 30))
            while True:
                start = cursor + timedelta(days=random.randint(0, gap_max))
                if start > LAST_APPROVED_START:
                    break
                end = start + timedelta(days=random.randint(3, 45))
                candidates.append((cell, start, end))
                cursor = end

        if len(candidates) >= n_approved or gap_max == 0:
            break
        gap_max = max(0, gap_max - 5)  # не хватает периодов: делаем промежутки короче

    for cell, start, end in random.sample(candidates, min(n_approved, len(candidates))):
        plans.append(("approved", cell, start, end, created_before(start, now)))

    # Ожидающие: будущие даты, созданы за последние 2 недели
    for _ in range(n_pending):
        cell = random.choice(cells)
        start = today + timedelta(days=random.randint(1, 60))
        end = start + timedelta(days=random.randint(3, 45))
        created = now - timedelta(
            days=random.randint(0, 14), hours=random.randint(0, 23),
            minutes=random.randint(0, 59),
        )
        plans.append(("pending", cell, start, end, created))

    # Отклонённые: любые даты
    for _ in range(n_rejected):
        cell = random.choice(cells)
        start = HISTORY_START + timedelta(
            days=random.randint(0, (today - HISTORY_START).days + 60)
        )
        end = start + timedelta(days=random.randint(3, 45))
        plans.append(("rejected", cell, start, end, created_before(start, now)))

    plans.sort(key=lambda p: p[4])  # id растут вместе с датой создания

    # --- заявки ---------------------------------------------------------
    rentals = []
    for status, cell, start, end, created in plans:
        days = (end - start).days
        rentals.append(Rental(
            user_id=random.choice(clients).id,
            cell_id=cell.id,
            start_date=start,
            end_date=end,
            total_amount=cell.daily_price * days,
            status=status,
            created_at=created,
        ))
    db.session.add_all(rentals)
    db.session.flush()

    # --- платежи для подтверждённых заявок -----------------------------
    payments = []
    for rental in rentals:
        if rental.status != "approved":
            continue
        paid_at = min(
            rental.created_at + timedelta(hours=random.randint(1, 48)),
            now,
        )
        payments.append(Payment(
            rental_id=rental.id,
            amount=rental.total_amount,
            status=random.choice(PAYMENT_STATUSES),
            payment_method=random.choice(PAYMENT_METHODS),
            transaction_reference=uuid4().hex,
            created_at=paid_at,
        ))
    db.session.add_all(payments)

    # --- журнал аудита (по желанию) -------------------------------------
    audit_count = 0
    if with_audit:
        logs = []
        cell_numbers = {c.id: c.number for c in cells}

        for rental in rentals:
            logs.append(AuditLog(
                user_id=rental.user_id, action="rental_created",
                details=f"Создана заявка №{rental.id} на ячейку {cell_numbers[rental.cell_id]}",
                ip_address=random_ip(), created_at=rental.created_at,
            ))
            if rental.status in ("approved", "rejected"):
                employee = random.choice(employees)
                approved = rental.status == "approved"
                logs.append(AuditLog(
                    user_id=employee.id,
                    action="rental_approved" if approved else "rental_rejected",
                    details=(
                        f"Сотрудник {employee.email} "
                        f"{'подтвердил' if approved else 'отклонил'} заявку №{rental.id}"
                    ),
                    ip_address=random_ip(),
                    created_at=min(
                        rental.created_at + timedelta(hours=random.randint(1, 30)), now
                    ),
                ))

        for client in clients:
            for _ in range(random.randint(3, 8)):
                logs.append(AuditLog(
                    user_id=client.id, action="login_success",
                    details=f"Успешный вход: {client.email}",
                    ip_address=random_ip(),
                    created_at=random_datetime_between(client.created_at, now),
                ))
            for _ in range(random.choice([0, 0, 1, 2, 3])):
                logs.append(AuditLog(
                    user_id=client.id, action="login_failed",
                    details=f"Неудачный вход: {client.email} (неверный пароль)",
                    ip_address=random_ip(),
                    created_at=random_datetime_between(client.created_at, now),
                ))

        # подозрительная активность: перебор паролей несуществующих аккаунтов
        for _ in range(120):
            logs.append(AuditLog(
                user_id=None, action="login_failed",
                details=f"Неудачный вход: admin{random.randint(1, 30)}@example.com (аккаунт не найден)",
                ip_address=random.choice(SUSPICIOUS_IPS),
                created_at=random_datetime_between(now - timedelta(days=60), now),
            ))

        db.session.add_all(logs)
        audit_count = len(logs)

    db.session.commit()

    return {
        "clients": len(clients),
        "employees": len(employees),
        "warehouses": len(warehouses),
        "cells": len(cells),
        "rentals": len(rentals),
        "payments": len(payments),
        "audit_logs": audit_count,
    }


def verify_no_overlaps():
    """Проверка: у подтверждённых аренд одной ячейки периоды не пересекаются."""
    rows = (
        db.session.query(Rental.cell_id, Rental.start_date, Rental.end_date)
        .filter(Rental.status == "approved")
        .join(Cell, Cell.id == Rental.cell_id)
        .join(Warehouse, Warehouse.id == Cell.warehouse_id)
        .filter(Warehouse.description == SEED_MARK)
        .order_by(Rental.cell_id, Rental.start_date)
        .all()
    )

    previous_cell, previous_end = None, None
    for cell_id, start, end in rows:
        if cell_id == previous_cell and start < previous_end:
            return False
        previous_cell, previous_end = cell_id, end

    return True


# ----------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="Тестовые данные для курсовой")
    parser.add_argument("--rentals", type=int, default=5000, help="сколько заявок создать")
    parser.add_argument("--clients", type=int, default=200, help="сколько клиентов создать")
    parser.add_argument("--with-audit", action="store_true", help="добавить записи журнала аудита")
    parser.add_argument("--clean", action="store_true", help="удалить тестовые данные seed.py")
    args = parser.parse_args()

    with app.app_context():
        db.create_all()

        if args.clean:
            result = clean_seed()
            print("Тестовые данные удалены:")
            for table, count in result.items():
                print(f"  {table}: {count}")
            return

        already = db.session.query(func.count(User.id)).filter(
            User.email.like(f"%@{SEED_EMAIL_DOMAIN}")
        ).scalar()

        if already:
            print("Тестовые данные уже есть. Сначала выполните: python seed.py --clean")
            return

        result = seed(args.rentals, args.clients, args.with_audit)

        print("Готово. Создано:")
        for table, count in result.items():
            print(f"  {table}: {count}")

        statuses = dict(
            db.session.query(Rental.status, func.count(Rental.id))
            .group_by(Rental.status).all()
        )
        print("Заявки по статусам (во всей БД):", statuses)
        print("Пересечения подтверждённых аренд:", "нет (OK)" if verify_no_overlaps() else "ЕСТЬ!")
        print(f"\nЛогин тестового клиента: client0001@{SEED_EMAIL_DOMAIN}")
        print(f"Пароль всех тестовых пользователей: {SEED_PASSWORD}")


if __name__ == "__main__":
    main()