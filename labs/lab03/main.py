from contextlib import asynccontextmanager

from fastapi import FastAPI

from labs.lab03.database import initialize_database
from labs.lab03.routers import categories, records


@asynccontextmanager
async def lifespan(app: FastAPI):
    initialize_database()
    yield


app = FastAPI(
    title="Cybersecurity REST API",
    description="Laboratory Work 3. Variant 8.",
    version="1.0.0",
    lifespan=lifespan,
)

app.include_router(categories.router)
app.include_router(records.router)


@app.get("/")
def root():
    return {
        "message": "Laboratory Work 3",
        "variant": 8,
        "status": "running",
    }


@app.get("/health")
def health():
    return {"status": "ok"}
