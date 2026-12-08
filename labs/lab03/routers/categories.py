import sqlite3

from fastapi import APIRouter, HTTPException, Response, status
from pydantic import BaseModel, Field

from labs.lab03 import repository

router = APIRouter(prefix="/categories", tags=["Categories"])


class CategoryCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)


@router.get("")
def list_categories():
    return repository.list_categories()


@router.get("/{category_id}")
def get_category(category_id: int):
    category = repository.get_category(category_id)

    if category is None:
        raise HTTPException(
            status_code=404,
            detail="Category not found",
        )

    return category


@router.post("", status_code=status.HTTP_201_CREATED)
def create_category(data: CategoryCreate):
    try:
        return repository.create_category(data.name)
    except sqlite3.IntegrityError as error:
        raise HTTPException(
            status_code=409,
            detail="Category already exists or is invalid",
        ) from error


@router.delete(
    "/{category_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def delete_category(category_id: int):
    try:
        deleted = repository.delete_category(category_id)
    except sqlite3.IntegrityError as error:
        raise HTTPException(
            status_code=409,
            detail="Category is used by existing records",
        ) from error

    if not deleted:
        raise HTTPException(
            status_code=404,
            detail="Category not found",
        )

    return Response(status_code=204)
