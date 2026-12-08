from contextlib import closing
from typing import Any

from labs.lab03.database import get_connection

RECORD_SELECT = """
SELECT r.id, r.code, r.title, r.category_id,
       c.name AS category_name, r.value, r.status
FROM records AS r
JOIN categories AS c ON c.id = r.category_id
"""


class NotFoundError(Exception):
    """Requested object does not exist."""


def list_categories() -> list[dict]:
    with closing(get_connection()) as conn:
        rows = conn.execute("SELECT id, name FROM categories ORDER BY id").fetchall()
        return [dict(row) for row in rows]


def get_category(category_id: int) -> dict | None:
    with closing(get_connection()) as conn:
        row = conn.execute(
            "SELECT id, name FROM categories WHERE id = ?",
            (category_id,),
        ).fetchone()
        return dict(row) if row else None


def create_category(name: str) -> dict:
    with closing(get_connection()) as conn, conn:
        cursor = conn.execute(
            "INSERT INTO categories (name) VALUES (?)",
            (name,),
        )
        return {"id": cursor.lastrowid, "name": name}


def delete_category(category_id: int) -> bool:
    with closing(get_connection()) as conn, conn:
        cursor = conn.execute(
            "DELETE FROM categories WHERE id = ?",
            (category_id,),
        )
        return cursor.rowcount > 0


def list_records(
    category_id: int | None = None,
    status: str | None = None,
    min_value: float | None = None,
    q: str | None = None,
    limit: int = 20,
    offset: int = 0,
) -> list[dict]:
    conditions = []
    params: list[Any] = []

    if category_id is not None:
        conditions.append("r.category_id = ?")
        params.append(category_id)

    if status is not None:
        conditions.append("r.status = ?")
        params.append(status)

    if min_value is not None:
        conditions.append("r.value >= ?")
        params.append(min_value)

    if q is not None:
        conditions.append("instr(r.title, ?) > 0")
        params.append(q)

    query = RECORD_SELECT

    if conditions:
        query += " WHERE " + " AND ".join(conditions)

    query += " ORDER BY r.id LIMIT ? OFFSET ?"
    params.extend([limit, offset])

    with closing(get_connection()) as conn:
        rows = conn.execute(query, params).fetchall()
        return [dict(row) for row in rows]


def get_record(record_id: int) -> dict | None:
    with closing(get_connection()) as conn:
        row = conn.execute(
            RECORD_SELECT + " WHERE r.id = ?",
            (record_id,),
        ).fetchone()
        return dict(row) if row else None


def ensure_category(conn, category_id: int) -> None:
    row = conn.execute(
        "SELECT id FROM categories WHERE id = ?",
        (category_id,),
    ).fetchone()

    if row is None:
        raise NotFoundError("Category not found")


def insert_record(conn, data: dict) -> dict:
    ensure_category(conn, data["category_id"])

    cursor = conn.execute(
        """
        INSERT INTO records
            (code, title, category_id, value, status)
        VALUES
            (:code, :title, :category_id, :value, :status)
        """,
        data,
    )

    row = conn.execute(
        RECORD_SELECT + " WHERE r.id = ?",
        (cursor.lastrowid,),
    ).fetchone()

    return dict(row)


def create_record(data: dict) -> dict:
    with closing(get_connection()) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        return insert_record(conn, data)


def replace_record(record_id: int, data: dict) -> dict:
    with closing(get_connection()) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")

        existing = conn.execute(
            "SELECT id FROM records WHERE id = ?",
            (record_id,),
        ).fetchone()

        if existing is None:
            raise NotFoundError("Record not found")

        ensure_category(conn, data["category_id"])

        params = {**data, "id": record_id}

        conn.execute(
            """
            UPDATE records
            SET code = :code,
                title = :title,
                category_id = :category_id,
                value = :value,
                status = :status
            WHERE id = :id
            """,
            params,
        )

        row = conn.execute(
            RECORD_SELECT + " WHERE r.id = ?",
            (record_id,),
        ).fetchone()

        return dict(row)


def delete_record(record_id: int) -> bool:
    with closing(get_connection()) as conn, conn:
        cursor = conn.execute(
            "DELETE FROM records WHERE id = ?",
            (record_id,),
        )
        return cursor.rowcount > 0


def create_records_bulk(items: list[dict]) -> list[dict]:
    with closing(get_connection()) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        return [insert_record(conn, item) for item in items]
