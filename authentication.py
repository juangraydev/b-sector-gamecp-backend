import base64
import binascii
import io
import logging
import re
import secrets
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import jwt
import pyotp
import qrcode
import qrcode.image.svg
from cryptography.fernet import Fernet, InvalidToken
from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response
from pydantic import BaseModel, field_validator

import database
import sessions
import two_factor_store
from config import Settings, get_settings

router = APIRouter(prefix="/auth", tags=["authentication"])
logger = logging.getLogger("bsector")


def validate_legacy_password(value: str) -> str:
    if not 1 <= len(value) <= 32 or not re.fullmatch(r"[\x21-\x7e]+", value):
        raise ValueError("Invalid password")
    return value


def validate_new_password(value: str) -> str:
    validate_legacy_password(value)
    if not 8 <= len(value) <= 13 or not all(
        re.search(pattern, value) for pattern in (r"[A-Z]", r"[a-z]", r"[0-9]", r"[^A-Za-z0-9]")
    ):
        raise ValueError("Password must be 8-13 characters and include upper, lower, number and symbol")
    return value


def validate_pin(value: str) -> str:
    if not re.fullmatch(r"[0-9]{6}", value):
        raise ValueError("PIN must be six digits")
    return value


class Login(BaseModel):
    username: str
    password: str

    @field_validator("username")
    @classmethod
    def valid_username(cls, value: str) -> str:
        if not 1 <= len(value) <= 13 or not re.fullmatch(r"[\x21-\x7e]+", value):
            raise ValueError("Invalid username")
        return value

    @field_validator("password")
    @classmethod
    def valid_password(cls, value: str) -> str:
        return validate_legacy_password(value)


class Registration(Login):
    email: str
    pin: str

    @field_validator("username")
    @classmethod
    def registration_username(cls, value: str) -> str:
        if not re.fullmatch(r"[A-Za-z0-9_]{4,12}", value):
            raise ValueError("Username must be 4-12 letters, numbers or underscores")
        return value

    @field_validator("password")
    @classmethod
    def registration_password(cls, value: str) -> str:
        return validate_new_password(value)

    @field_validator("email")
    @classmethod
    def valid_email(cls, value: str) -> str:
        if len(value) > 50 or not re.fullmatch(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", value):
            raise ValueError("Invalid email")
        return value

    @field_validator("pin")
    @classmethod
    def valid_pin(cls, value: str) -> str:
        return validate_pin(value)


class Verification(BaseModel):
    code: str

    @field_validator("code")
    @classmethod
    def valid_code(cls, value: str) -> str:
        if not re.fullmatch(r"[0-9]{6}", value):
            raise ValueError("Code must be six digits")
        return value


@dataclass(frozen=True)
class Session:
    username: str
    session_id: str
    expires: int


def current_session(authorization: str | None = Header(default=None), settings: Settings = Depends(get_settings)) -> Session:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Authentication required")
    try:
        payload = jwt.decode(
            authorization[7:], settings.session_secret, algorithms=["HS256"],
            options={"require": ["sub", "exp", "iat", "jti", "scope", "two_factor_id"]},
        )
        username, session_id, expires = payload["sub"], payload["jti"], payload["exp"]
        if (not isinstance(username, str) or not re.fullmatch(r"[\x21-\x7e]{1,13}", username)
                or not isinstance(session_id, str) or not re.fullmatch(r"[a-f0-9]{64}", session_id)
                or payload["scope"] != "session"
                or not isinstance(payload["two_factor_id"], str)
                or not re.fullmatch(r"[a-f0-9]{32}", payload["two_factor_id"])
                or not isinstance(expires, int)):
            raise jwt.InvalidTokenError("Invalid session claims")
    except jwt.InvalidTokenError as exc:
        raise HTTPException(status_code=401, detail="Invalid or expired session") from exc
    if sessions.is_revoked(settings.session_db_path, session_id):
        raise HTTPException(status_code=401, detail="Invalid or expired session")
    factor = two_factor_store.get_factor(settings, username)
    if not factor or not factor["enabled"] or factor["enrollment_id"] != payload["two_factor_id"]:
        raise HTTPException(status_code=401, detail="Invalid or expired session")
    return Session(username, session_id, expires)


def current_challenge(authorization: str | None = Header(default=None), settings: Settings = Depends(get_settings)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Sign in again to continue.")
    try:
        payload = jwt.decode(
            authorization[7:], settings.session_secret, algorithms=["HS256"],
            options={"require": ["sub", "exp", "iat", "jti", "scope", "two_factor_id"]},
        )
        username, challenge_id, factor_id, expires = payload["sub"], payload["jti"], payload["two_factor_id"], payload["exp"]
        if (payload["scope"] != "two_factor" or not isinstance(username, str)
                or not re.fullmatch(r"[\x21-\x7e]{1,13}", username)
                or not isinstance(challenge_id, str) or not re.fullmatch(r"[a-f0-9]{64}", challenge_id)
                or not isinstance(factor_id, str) or not re.fullmatch(r"[a-f0-9]{32}", factor_id)
                or not isinstance(expires, int)):
            raise jwt.InvalidTokenError("Invalid challenge claims")
    except jwt.InvalidTokenError as exc:
        raise HTTPException(status_code=401, detail="Sign in again to continue.") from exc
    if sessions.is_challenge_used(settings.session_db_path, challenge_id):
        raise HTTPException(status_code=401, detail="Sign in again to continue.")
    factor = two_factor_store.get_factor(settings, username)
    if not factor or factor["enrollment_id"] != factor_id:
        raise HTTPException(status_code=401, detail="Sign in again to continue.")
    return username, factor, challenge_id, expires


def decrypt_factor(settings: Settings, factor) -> str:
    try:
        return Fernet(settings.totp_encryption_key.encode("ascii")).decrypt(
            factor["secret"].encode("ascii")
        ).decode("ascii")
    except (InvalidToken, UnicodeError) as exc:
        logger.error("Unable to decrypt two-factor enrollment; check the encryption key and stored data.")
        raise HTTPException(status_code=503, detail="Two-factor authentication is unavailable.") from exc


def factor_totp(settings: Settings, factor) -> pyotp.TOTP:
    try:
        return pyotp.TOTP(decrypt_factor(settings, factor))
    except (binascii.Error, ValueError) as exc:
        logger.error("Invalid stored two-factor enrollment.")
        raise HTTPException(status_code=503, detail="Two-factor authentication is unavailable.") from exc


@router.post("/login")
def login(data: Login, response: Response, settings: Settings = Depends(get_settings)):
    user = database.authenticate(settings, data.username, data.password)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid username or password")
    factor = two_factor_store.get_or_create_factor(settings, data.username)
    now = datetime.now(timezone.utc)
    token = jwt.encode(
        {"sub": data.username, "iat": now, "exp": now + timedelta(minutes=5),
         "jti": secrets.token_hex(32), "scope": "two_factor", "two_factor_id": factor["enrollment_id"]},
        settings.session_secret,
        algorithm="HS256",
    )
    response.headers["Cache-Control"] = "no-store"
    return {"challenge": token, "expires_in": 300}


@router.get("/two-factor")
def two_factor_setup(response: Response, challenge=Depends(current_challenge), settings: Settings = Depends(get_settings)):
    response.headers["Cache-Control"] = "no-store"
    username, factor, _, _ = challenge
    if factor["enabled"]:
        return {"setup_required": False}
    totp = factor_totp(settings, factor)
    secret = totp.secret
    uri = totp.provisioning_uri(name=username, issuer_name="B-Sector GameCP")
    image = qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathImage)
    buffer = io.BytesIO()
    image.save(buffer)
    return {
        "setup_required": True,
        "secret": secret,
        "qr_code": "data:image/svg+xml;base64," + base64.b64encode(buffer.getvalue()).decode("ascii"),
    }


@router.post("/two-factor")
def verify_two_factor(data: Verification, response: Response, challenge=Depends(current_challenge), settings: Settings = Depends(get_settings)):
    username, factor, challenge_id, expires = challenge
    retry_after = sessions.account_attempt(settings.session_db_path, username, "two_factor")
    if retry_after:
        raise HTTPException(status_code=429, detail="Too many attempts. Please try again later.",
                            headers={"Retry-After": str(retry_after)})
    totp = factor_totp(settings, factor)
    current_step = int(time.time()) // totp.interval
    try:
        step = next(
            (candidate for candidate in (current_step, current_step - 1, current_step + 1)
             if candidate > factor["last_step"] and secrets.compare_digest(totp.at(candidate * totp.interval), data.code)),
            None,
        )
    except (binascii.Error, ValueError) as exc:
        logger.error("Invalid stored two-factor enrollment.")
        raise HTTPException(status_code=503, detail="Two-factor authentication is unavailable.") from exc
    if expires <= int(time.time()):
        raise HTTPException(status_code=401, detail="Sign in again to continue.")
    if step is None or not two_factor_store.accept_step(settings, username, factor["enrollment_id"], step):
        raise HTTPException(status_code=400, detail="Invalid or already used code. Try a new code.")
    if expires <= int(time.time()) or not sessions.consume_challenge(settings.session_db_path, challenge_id, expires):
        raise HTTPException(status_code=401, detail="Sign in again to continue.")
    now = datetime.now(timezone.utc)
    token = jwt.encode(
        {"sub": username, "iat": now, "exp": now + timedelta(hours=settings.session_hours),
         "jti": secrets.token_hex(32), "scope": "session", "two_factor_id": factor["enrollment_id"]},
        settings.session_secret,
        algorithm="HS256",
    )
    response.headers["Cache-Control"] = "no-store"
    return {"token": token, "expires_in": settings.session_hours * 3600}


@router.post("/register", status_code=201)
def register(data: Registration, request: Request, settings: Settings = Depends(get_settings)):
    # Do not trust client-supplied forwarding headers.
    ip = request.client.host if request.client else ""
    try:
        database.register(settings, data.username, data.password, data.email, data.pin, ip[:15])
    except database.AccountExists as exc:
        raise HTTPException(status_code=409, detail="Account already exists") from exc
    return {"message": "Account created. You can now sign in."}


@router.post("/logout")
def logout(session: Session = Depends(current_session), settings: Settings = Depends(get_settings)):
    sessions.revoke(settings.session_db_path, session.session_id, session.expires)
    return {"message": "Signed out."}
