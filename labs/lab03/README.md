# Laboratory Work 3

## Variant 8

## Description

Development of a REST API using FastAPI and SQLite
for managing recovery measurements.

## Technologies

- Python
- FastAPI
- SQLite
- Pydantic
- Uvicorn
- Ruff
- Swagger UI

## Functionality

- Database initialization
- Database seeding
- Category management
- Record management
- Data validation
- Filtering and pagination
- Bulk record creation
- Error handling

## Database

- Categories: 3
- Initial records: 8

## Run

Initialize the database:

```bash
python -m labs.lab03.database
```

Populate the database:

```bash
python -m labs.lab03.seed
```

Start the server:

```bash
python -m uvicorn labs.lab03.main:app --reload
```

Swagger UI:

http://127.0.0.1:8000/docs

## Testing

- GET: 200 OK
- POST: 201 Created
- PUT: 200 OK
- DELETE: 204 No Content
- Not Found: 404
- Validation Error: 422
- Bulk creation: 201 Created

## Code quality

Ruff: All checks passed.