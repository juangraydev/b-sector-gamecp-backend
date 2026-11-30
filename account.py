from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, field_validator, model_validator

import database
import sessions
from authentication import Session, current_session, validate_legacy_password, validate_new_password, validate_pin
from config import Settings, get_settings

router = APIRouter(prefix="/account", tags=["account"])


@router.get("/two-factor")
def two_factor_status(_session: Session = Depends(current_session)):
    return {"enabled": True}


class ChangePassword(BaseModel):
    current_password: str
    current_pin: str
    new_password: str

    @field_validator("current_password")
    @classmethod
    def valid_current(cls, value: str) -> str:
        return validate_legacy_password(value)

    @field_validator("new_password")
    @classmethod
    def valid_new(cls, value: str) -> str:
        return validate_new_password(value)

    @field_validator("current_pin")
    @classmethod
    def valid_pin(cls, value: str) -> str:
        return validate_pin(value)

    @model_validator(mode="after")
    def different_password(self):
        if self.current_password == self.new_password:
            raise ValueError("Choose a different password")
        return self


class ChangePin(BaseModel):
    current_pin: str
    current_password: str
    new_pin: str

    @field_validator("current_password")
    @classmethod
    def valid_password(cls, value: str) -> str:
        return validate_legacy_password(value)

    @field_validator("current_pin", "new_pin")
    @classmethod
    def valid_pin(cls, value: str) -> str:
        return validate_pin(value)

    @model_validator(mode="after")
    def different_pin(self):
        if self.current_pin == self.new_pin:
            raise ValueError("Choose a different PIN")
        return self


def check_attempt(settings: Settings, session: Session, operation: str):
    retry_after = sessions.account_attempt(settings.session_db_path, session.username, operation)
    if retry_after:
        raise HTTPException(
            status_code=429,
            detail="Too many attempts. Please try again later.",
            headers={"Retry-After": str(retry_after)},
        )


@router.post("/change-password")
def change_password(data: ChangePassword, session: Session = Depends(current_session), settings: Settings = Depends(get_settings)):
    check_attempt(settings, session, "password")
    if not database.change_password(settings, session.username, data.current_password, data.new_password, data.current_pin):
        raise HTTPException(status_code=400, detail="The current password or PIN is incorrect.")
    return {"message": "Your password has been changed successfully."}


@router.post("/change-pin")
def change_pin(data: ChangePin, session: Session = Depends(current_session), settings: Settings = Depends(get_settings)):
    check_attempt(settings, session, "pin")
    if not database.change_pin(settings, session.username, data.current_pin, data.new_pin, data.current_password):
        raise HTTPException(status_code=400, detail="The current password or PIN is incorrect.")
    return {"message": "Your PIN has been changed successfully."}
