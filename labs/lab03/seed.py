import json
import math
import sqlite3
from contextlib import closing
from pathlib import Path

from labs.lab03.database import get_connection, initialize_database

SEED_PATH = Path(__file__).resolve().parent / "data" / "seed.json"


def validate_data(data: dict) -> None:
    """Validate seed data."""
    categories = data["categories"]
    records = data["records"]

    if not categories or not records:
        raise ValueError("Seed data must not be empty")

    for record in records:
        value = record["value"]

        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise TypeError("Invalid record value")

        if not math.isfinite(value) or value < 0:
            raise ValueError("Record value must be finite and non-negative")

        if record["status"] not in {"new", "in_progress", "done"}:
            raise ValueError("Invalid record status")


def seed_database() -> None:
    """Populate the database with initial data."""
    initialize_database()

    with SEED_PATH.open(encoding="utf-8") as file:
        data = json.load(file)

    validate_data(data)

    with closing(get_connection()) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")

        categories_count = connection.execute(
            "SELECT COUNT(*) FROM categories"
        ).fetchone()[0]

        records_count = connection.execute("SELECT COUNT(*) FROM records").fetchone()[0]

        if categories_count or records_count:
            print("Database already contains data.")
            print(f"Categories: {categories_count}")
            print(f"Records: {records_count}")
            return

        for category in data["categories"]:
            connection.execute(
                "INSERT INTO categories (id, name) VALUES (?, ?)",
                (category["id"], category["name"]),
            )

        for record in data["records"]:
            connection.execute(
                """
                INSERT INTO records
                    (code, title, category_id, value, status)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    record["code"],
                    record["title"],
                    record["category_id"],
                    record["value"],
                    record["status"],
                ),
            )

    print("Database seeded successfully.")
    print(f"Categories: {len(data['categories'])}")
    print(f"Records: {len(data['records'])}")


def main() -> None:
    """Run database seeding."""
    try:
        seed_database()
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error) as error:
        print(f"Seeding failed: {error}")
        raise SystemExit(1) from error


if __name__ == "__main__":
    main()
