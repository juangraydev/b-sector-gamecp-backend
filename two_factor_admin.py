import argparse

import database
from authentication import Login
from config import get_settings


def main():
    parser = argparse.ArgumentParser(description="Manage B-Sector GameCP two-factor authentication.")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("init", help="Create the GameCP two-factor table if it does not exist.")
    reset = commands.add_parser("reset", help="Reset an account's authenticator and invalidate its sessions.")
    reset.add_argument("username")
    reset.add_argument("--confirm", action="store_true", required=True, help="Confirm the reset.")
    args = parser.parse_args()
    settings = get_settings()

    with database.connection(settings) as conn:
        cursor = conn.cursor()
        try:
            if args.command == "init":
                cursor.execute(
                    """IF OBJECT_ID(N'dbo.BSectorGameCP_TwoFactor', N'U') IS NULL
                       CREATE TABLE [dbo].[BSectorGameCP_TwoFactor] (
                         [account_id] binary(13) NOT NULL PRIMARY KEY,
                         [enrollment_id] char(32) NOT NULL,
                         [secret] varchar(512) NOT NULL,
                         [enabled] bit NOT NULL,
                         [last_step] bigint NOT NULL
                       )"""
                )
                conn.commit()
                print("Two-factor table is ready.")
            else:
                username = Login.valid_username(args.username)
                cursor.execute(
                    """SET NOCOUNT ON;
                       DECLARE @deleted TABLE ([account_id] binary(13));
                       DELETE FROM [dbo].[BSectorGameCP_TwoFactor]
                       OUTPUT DELETED.[account_id] INTO @deleted
                       WHERE [account_id] = CONVERT(binary(13), CONVERT(varchar(13), %s));
                       SELECT COUNT(*) FROM @deleted;""",
                    (username,),
                )
                row = cursor.fetchone()
                if row is None or row[0] not in (0, 1):
                    raise RuntimeError("Unexpected two-factor reset result")
                if row[0] == 0:
                    conn.rollback()
                    raise SystemExit("No authenticator enrollment found for that account.")
                conn.commit()
                print("Authenticator reset. The account must enroll again at its next GameCP login.")
        except Exception:
            conn.rollback()
            raise


if __name__ == "__main__":
    main()
