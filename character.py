from datetime import date
import logging

from fastapi import APIRouter, Depends, HTTPException, Query, Response
import pymssql

import character_data
import history_api
from authentication import Session, current_session
from config import Settings, get_settings

router = APIRouter(prefix="/character", tags=["character"])
logger = logging.getLogger("bsector")


def history_name(name: str) -> str:
    name = name.strip()
    if not name:
        raise HTTPException(status_code=422, detail="Enter a character name.")
    return name


@router.get("/history/items")
def history_items(
    response: Response,
    name: str = Query(min_length=1, max_length=17),
    day: date = Query(),
    _session: Session = Depends(current_session),
    settings: Settings = Depends(get_settings),
):
    response.headers["Cache-Control"] = "no-store"
    return history_api.item_history(settings, history_name(name), day)


@router.get("/history/items/file")
def history_file(
    response: Response,
    name: str = Query(min_length=1, max_length=17),
    day: date = Query(),
    file: str = Query(min_length=1, max_length=512),
    _session: Session = Depends(current_session),
    settings: Settings = Depends(get_settings),
):
    response.headers["Cache-Control"] = "no-store"
    result = history_api.item_history_file(settings, history_name(name), day, file)
    try:
        result["items"] = character_data.history_item_metadata(settings, result["content"])
    except (pymssql.Error, ValueError) as exc:
        logger.warning("History item metadata unavailable: %s", type(exc).__name__)
        result["items"] = None
        result["item_error"] = "Item names and icons are unavailable for this log."
    return result


@router.get("/my-characters")
def my_characters(
    response: Response,
    serial: int | None = Query(default=None, gt=0, le=2147483647),
    session: Session = Depends(current_session),
    settings: Settings = Depends(get_settings),
):
    response.headers["Cache-Control"] = "no-store"
    result = character_data.my_characters(settings, session.username, serial)
    if result is None:
        raise HTTPException(status_code=404, detail="Account or character not found.")
    return result


@router.get("/search")
def search_character(
    response: Response,
    name: str = Query(min_length=1, max_length=17),
    _session: Session = Depends(current_session),
    settings: Settings = Depends(get_settings),
):
    response.headers["Cache-Control"] = "no-store"
    name = name.strip()
    if not name:
        raise HTTPException(status_code=422, detail="Enter a character name.")
    try:
        result = character_data.search_character(settings, name)
    except character_data.DuplicateCharacterName:
        raise HTTPException(status_code=409, detail="Multiple characters match that name.")
    if result is None:
        raise HTTPException(status_code=404, detail="Character not found.")
    return result
