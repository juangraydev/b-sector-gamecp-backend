from fastapi import APIRouter, Depends, HTTPException

import database
from authentication import Session, current_session
from config import Settings, get_settings

router = APIRouter(tags=["dashboard"])


@router.get("/dashboard")
def get_dashboard(session: Session = Depends(current_session), settings: Settings = Depends(get_settings)):
    result = database.dashboard(settings, session.username)
    if not result:
        raise HTTPException(status_code=404, detail="Account not found")
    return result
