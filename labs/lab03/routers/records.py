import sqlite3

from fastapi import APIRouter, HTTPException, Query, Response

from labs.lab03 import repository
from labs.lab03.schemas import (
    RecordBulk,
    RecordCreate,
    RecordRead,
    RecordReplace,
)

router = APIRouter(prefix="/records", tags=["Records"])


@router.get("", response_model=list[RecordRead])
def list_records(
    category_id: int | None = None,
    status: str | None = None,
    min_value: float | None = None,
    q: str | None = None,
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
):
    return repository.list_records(
        category_id=category_id,
        status=status,
        min_value=min_value,
        q=q,
        limit=limit,
        offset=offset,
    )


@router.post(
    "",
    response_model=RecordRead,
    status_code=201,
)
def create_record(data: RecordCreate):
    try:
        return repository.create_record(data.model_dump())
    except repository.NotFoundError as error:
        raise HTTPException(
            status_code=404,
            detail=str(error),
        ) from error
    except sqlite3.IntegrityError as error:
        raise HTTPException(
            status_code=409,
            detail="Record already exists or is invalid",
        ) from error


@router.post(
    "/bulk",
    response_model=list[RecordRead],
    status_code=201,
)
def create_records_bulk(items: RecordBulk):
    try:
        return repository.create_records_bulk([item.model_dump() for item in items])
    except repository.NotFoundError as error:
        raise HTTPException(
            status_code=404,
            detail=str(error),
        ) from error
    except sqlite3.IntegrityError as error:
        raise HTTPException(
            status_code=409,
            detail="Bulk operation failed",
        ) from error


@router.get("/{record_id}", response_model=RecordRead)
def get_record(record_id: int):
    record = repository.get_record(record_id)

    if record is None:
        raise HTTPException(
            status_code=404,
            detail="Record not found",
        )

    return record


@router.put("/{record_id}", response_model=RecordRead)
def replace_record(record_id: int, data: RecordReplace):
    try:
        return repository.replace_record(
            record_id,
            data.model_dump(),
        )
    except repository.NotFoundError as error:
        raise HTTPException(
            status_code=404,
            detail=str(error),
        ) from error
    except sqlite3.IntegrityError as error:
        raise HTTPException(
            status_code=409,
            detail="Record update failed",
        ) from error


@router.delete("/{record_id}", status_code=204)
def delete_record(record_id: int):
    if not repository.delete_record(record_id):
        raise HTTPException(
            status_code=404,
            detail="Record not found",
        )

    return Response(status_code=204)
