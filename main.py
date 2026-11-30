import logging
import sqlite3
from contextlib import asynccontextmanager

import pymssql
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

import account
import authentication
import character
import dashboard
import sessions
from config import get_settings

logger = logging.getLogger("bsector")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    settings = get_settings()
    sessions.initialize(settings.session_db_path)
    yield


app = FastAPI(title="B-Sector GameCP API", lifespan=lifespan)
app.include_router(authentication.router)
app.include_router(character.router)
app.include_router(account.router)
app.include_router(dashboard.router)


@app.exception_handler(RequestValidationError)
async def validation_error(_request: Request, _exc: RequestValidationError):
    return JSONResponse(status_code=422, content={"detail": "Invalid request. Check the submitted fields."})


@app.exception_handler(pymssql.Error)
async def database_error(_request: Request, exc: pymssql.Error):
    logger.error("SQL Server operation failed: %s", type(exc).__name__)
    return JSONResponse(status_code=503, content={"detail": "Database unavailable"})


@app.exception_handler(sqlite3.Error)
async def session_error(_request: Request, exc: sqlite3.Error):
    logger.error("Session storage operation failed: %s", type(exc).__name__)
    return JSONResponse(status_code=503, content={"detail": "Session storage unavailable"})


@app.get("/health")
def health():
    return {"status": "ok"}
