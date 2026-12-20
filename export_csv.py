"""
Выгрузка заявок в CSV для загрузки в Yandex DataLens.

    python export_csv.py            # создаст rentals_export.csv

Почему CSV, а не прямое подключение: DataLens работает в облаке и не видит
PostgreSQL на вашем компьютере (localhost). Файл можно загрузить в DataLens
через «Подключение -> Файлы».

Персональные данные (ФИО, email) в выгрузку НЕ попадают: во внешний сервис
уходит только обезличенный идентификатор клиента.
"""

import csv

from app import app
from extensions import db
from models import Rental, Cell, Warehouse, Payment

OUTPUT_FILE = "rentals_export.csv"

COLUMNS = [
    "rental_id", "created_at", "created_month", "start_date", "end_date", "days",
    "status", "total_amount", "warehouse", "cell_number", "cell_size",
    "area_sqm", "daily_price", "payment_status", "payment_method", "client_id",
]


def main():
    with app.app_context():
        rows = (
            db.session.query(Rental, Cell, Warehouse, Payment)
            .join(Cell, Rental.cell_id == Cell.id)
            .join(Warehouse, Cell.warehouse_id == Warehouse.id)
            .outerjoin(Payment, Payment.rental_id == Rental.id)
            .order_by(Rental.id)
            .all()
        )

        # utf-8-sig: корректно открывается и в Excel, и в DataLens
        with open(OUTPUT_FILE, "w", newline="", encoding="utf-8-sig") as file:
            writer = csv.writer(file, delimiter=",")
            writer.writerow(COLUMNS)

            for rental, cell, warehouse, payment in rows:
                writer.writerow([
                    rental.id,
                    rental.created_at.strftime("%Y-%m-%d %H:%M:%S"),
                    rental.created_at.strftime("%Y-%m"),
                    rental.start_date.isoformat(),
                    rental.end_date.isoformat(),
                    (rental.end_date - rental.start_date).days,
                    rental.status,
                    rental.total_amount,
                    warehouse.name,
                    cell.number,
                    cell.size,
                    cell.area_sqm,
                    cell.daily_price,
                    payment.status if payment else "",
                    payment.payment_method if payment else "",
                    rental.user_id,
                ])

        print(f"Выгружено строк: {len(rows)} -> {OUTPUT_FILE}")


if __name__ == "__main__":
    main()