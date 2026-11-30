import secrets

import pyotp
from cryptography.fernet import Fernet

import database
from config import Settings


def get_factor(settings: Settings, username: str):
    with database.connection(settings) as conn:
        cursor = conn.cursor(as_dict=True)
        cursor.execute(
            """SELECT [enrollment_id], [secret], [enabled], [last_step]
               FROM [dbo].[BSectorGameCP_TwoFactor]
               WHERE [account_id] = CONVERT(binary(13), CONVERT(varchar(13), %s))""",
            (username,),
        )
        return cursor.fetchone()


def get_or_create_factor(settings: Settings, username: str):
    with database.connection(settings) as conn:
        cursor = conn.cursor(as_dict=True)
        try:
            cursor.execute(
                """SELECT [enrollment_id], [secret], [enabled], [last_step]
                   FROM [dbo].[BSectorGameCP_TwoFactor] WITH (UPDLOCK, HOLDLOCK)
                   WHERE [account_id] = CONVERT(binary(13), CONVERT(varchar(13), %s))""",
                (username,),
            )
            factor = cursor.fetchone()
            if factor is None:
                factor = {
                    "enrollment_id": secrets.token_hex(16),
                    "secret": Fernet(settings.totp_encryption_key.encode("ascii")).encrypt(
                        pyotp.random_base32().encode("ascii")
                    ).decode("ascii"),
                    "enabled": False,
                    "last_step": -1,
                }
                cursor.execute(
                    """INSERT INTO [dbo].[BSectorGameCP_TwoFactor]
                       ([account_id], [enrollment_id], [secret], [enabled], [last_step])
                       VALUES (CONVERT(binary(13), CONVERT(varchar(13), %s)), %s, %s, 0, -1)""",
                    (username, factor["enrollment_id"], factor["secret"]),
                )
            conn.commit()
            return factor
        except Exception:
            conn.rollback()
            raise


def accept_step(settings: Settings, username: str, enrollment_id: str, step: int) -> bool:
    with database.connection(settings) as conn:
        cursor = conn.cursor()
        try:
            cursor.execute(
                """SET NOCOUNT ON;
                   DECLARE @changed TABLE ([account_id] binary(13));
                   UPDATE [dbo].[BSectorGameCP_TwoFactor]
                   SET [enabled] = 1, [last_step] = %s
                   OUTPUT INSERTED.[account_id] INTO @changed
                   WHERE [account_id] = CONVERT(binary(13), CONVERT(varchar(13), %s))
                     AND [enrollment_id] = %s AND [last_step] < %s;
                   SELECT COUNT(*) FROM @changed;""",
                (step, username, enrollment_id, step),
            )
            row = cursor.fetchone()
            if row is None or row[0] not in (0, 1):
                raise RuntimeError("Unexpected two-factor update result")
            conn.commit()
            return row[0] == 1
        except Exception:
            conn.rollback()
            raise
