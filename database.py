from contextlib import contextmanager

import pymssql

from config import Settings


class AccountExists(Exception):
    pass


@contextmanager
def connection(settings: Settings):
    conn = pymssql.connect(
        server=settings.db_host,
        port=str(settings.db_port),
        user=settings.db_user,
        password=settings.db_password,
        database=settings.db_user_database,
        login_timeout=10,
        timeout=30,
        charset="UTF-8",
    )
    try:
        yield conn
    finally:
        conn.close()


def authenticate(settings: Settings, username: str, password: str):
    with connection(settings) as conn:
        cursor = conn.cursor(as_dict=True)
        cursor.execute(
            f"""SELECT CONVERT(varchar(13), [id]) AS username
                FROM [{settings.db_user_database}].[dbo].[tbl_rfaccount]
                WHERE [id] = CONVERT(binary(13), CONVERT(varchar(13), %s))
                  AND [password] = CONVERT(binary, CONVERT(varchar(32), %s))""",
            (username, password),
        )
        return cursor.fetchone()


def _update_credential(settings: Settings, query: str, params: tuple[str, str, str, str]) -> bool:
    with connection(settings) as conn:
        cursor = conn.cursor()
        try:
            cursor.execute(query, params)
            result = cursor.fetchone()
            if result is None or result[0] not in (0, 1):
                raise RuntimeError("Unexpected account update result")
            if result[0] == 0:
                conn.rollback()
                return False
            conn.commit()
            return True
        except Exception:
            conn.rollback()
            raise


def change_password(settings: Settings, username: str, current_password: str, new_password: str, current_pin: str) -> bool:
    return _update_credential(
        settings,
        f"""SET NOCOUNT ON;
            DECLARE @changed TABLE ([id] binary(13));
            UPDATE [{settings.db_user_database}].[dbo].[tbl_rfaccount]
            SET [password] = CONVERT(binary, CONVERT(varchar(32), %s))
            OUTPUT INSERTED.[id] INTO @changed
            WHERE [id] = CONVERT(binary(13), CONVERT(varchar(13), %s))
              AND [password] = CONVERT(binary, CONVERT(varchar(32), %s))
              AND [pin] = %s;
            SELECT COUNT(*) FROM @changed;""",
        (new_password, username, current_password, current_pin),
    )


def change_pin(settings: Settings, username: str, current_pin: str, new_pin: str, current_password: str) -> bool:
    return _update_credential(
        settings,
        f"""SET NOCOUNT ON;
            DECLARE @changed TABLE ([id] binary(13));
            UPDATE [{settings.db_user_database}].[dbo].[tbl_rfaccount]
            SET [pin] = %s
            OUTPUT INSERTED.[id] INTO @changed
            WHERE [id] = CONVERT(binary(13), CONVERT(varchar(13), %s))
              AND [pin] = %s
              AND [password] = CONVERT(binary, CONVERT(varchar(32), %s));
            SELECT COUNT(*) FROM @changed;""",
        (new_pin, username, current_pin, current_password),
    )


def register(settings: Settings, username: str, password: str, email: str, pin: str, ip: str):
    user_db = settings.db_user_database
    billing_db = settings.db_billing_database
    with connection(settings) as conn:
        cursor = conn.cursor()
        try:
            # Hold the account key range until all three inserts have committed.
            cursor.execute(
                f"""SELECT [id] FROM [{user_db}].[dbo].[tbl_rfaccount] WITH (UPDLOCK, HOLDLOCK)
                    WHERE [id] = CONVERT(binary(13), CONVERT(varchar(13), %s))""",
                (username,),
            )
            if cursor.fetchone():
                raise AccountExists()
            cursor.execute(
                f"""INSERT INTO [{user_db}].[dbo].[tbl_rfaccount]
                    ([id], [password], [accounttype], [birthdate], [Email], [pin])
                    VALUES (CONVERT(binary(13), CONVERT(varchar(13), %s)),
                            CONVERT(binary, CONVERT(varchar(32), %s)), 0, GETDATE(), %s, %s)""",
                (username, password, email, pin),
            )
            cursor.execute(
                f"""INSERT INTO [{user_db}].[dbo].[tbl_UserAccount] ([id], [createtime], [createip])
                    VALUES (CONVERT(binary(13), CONVERT(varchar(13), %s)), GETDATE(), %s)""",
                (username, ip),
            )
            cursor.execute(
                f"""INSERT INTO [{billing_db}].[dbo].[tbl_UserStatus]
                    ([Id], [Status], [DTStartPrem], [DTEndPrem], [Cash])
                    VALUES (CONVERT(binary(13), CONVERT(varchar(13), %s)),
                            '2', GETDATE(), DATEADD(day, %s, GETDATE()), 0)""",
                (username, settings.free_premium_days),
            )
            conn.commit()
        except Exception:
            conn.rollback()
            raise


def dashboard(settings: Settings, username: str):
    with connection(settings) as conn:
        cursor = conn.cursor(as_dict=True)
        cursor.execute(
            f"""SELECT RTRIM(CAST(ua.[id] AS varchar(13))) AS username,
                       ua.[createtime], ua.[lastlogintime], rf.[email], rf.[accounttype]
                FROM [{settings.db_user_database}].[dbo].[tbl_UserAccount] ua
                INNER JOIN [{settings.db_user_database}].[dbo].[tbl_rfaccount] rf ON ua.[id] = rf.[id]
                WHERE ua.[id] = CONVERT(binary(13), CONVERT(varchar(13), %s))""",
            (username,),
        )
        account = cursor.fetchone()
        if not account:
            return None
        cursor.execute(
            f"""SELECT [Cash] AS cash, [DTEndPrem] AS premium_end, [Status] AS status
                FROM [{settings.db_billing_database}].[dbo].[tbl_UserStatus]
                WHERE [id] = CONVERT(binary(13), CONVERT(varchar(13), %s))""",
            (username,),
        )
        return {"account": account, "billing": cursor.fetchone()}
